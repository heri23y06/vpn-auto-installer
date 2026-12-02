#!/usr/bin/env bash
# vpn_auto_installer.sh
# Lightweight auto installer for tunneling services (Optimized for 1GB RAM VPS)
# Supports: Debian 10+, Ubuntu 20.04+
# Protocols: SSH (Plain + WS TLS/Non-TLS), SSH UDP (BadVPN 7100-7300), VLESS, VMESS, TROJAN (via Xray)

set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
LOGFILE="/var/log/vpn_installer.log"
mkdir -p /var/log
exec > >(tee -a "$LOGFILE") 2>&1

#########################
# Global Variables & Ports
#########################
OS=""
VERSION_ID=""
DOMAIN_FILE="/etc/xray/domain"
DOMAIN=""
[[ -f "$DOMAIN_FILE" ]] && DOMAIN=$(cat "$DOMAIN_FILE")

PORT_TLS=443
PORT_HTTP=80
SSH_PORT=22
BADVPN_PORTS=(7100 7200 7300)

CERT_CRT="/etc/ssl/certs/xray.crt"
CERT_KEY="/etc/ssl/private/xray.key"

#########################
# Helpers
#########################
info() { echo -e "\e[1;34m[INFO]\e[0m $*"; }
warn() { echo -e "\e[1;33m[WARN]\e[0m $*"; }
err()  { echo -e "\e[1;31m[ERROR]\e[0m $*"; }

check_root() {
    if [[ "$EUID" -ne 0 ]]; then
        err "Script harus dijalankan sebagai root (sudo bash $0)"
        exit 1
    fi
}

detect_os() {
    if [[ -f /etc/os-release ]]; then
        . /etc/os-release
        OS=$ID
        VERSION_ID=$VERSION_ID
    else
        err "OS tidak didukung."
        exit 1
    fi
    case "$OS" in
        debian|ubuntu) info "Terdeteksi: $PRETTY_NAME" ;;
        *) err "Hanya mendukung Debian atau Ubuntu."; exit 1 ;;
    esac
}

#########################
# RAM & Swap Optimization (Crucial for 1GB RAM)
#########################
setup_swap_and_sysctl() {
    info "Memeriksa Swap dan optimasi jaringan (TCP BBR)..."
    if [[ $(swapon --show | wc -l) -eq 0 ]]; then
        info "Membuat Swapfile 2GB untuk mencegah Out-Of-Memory..."
        fallocate -l 2G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=2048
        chmod 600 /swapfile
        mkswap /swapfile
        if swapon /swapfile 2>/dev/null; then
            grep -q '/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
        else
            warn "Swap tidak didukung di kontainer ini, melewati..."
            rm -f /swapfile
        fi
    else
        info "Swap sudah aktif."
    fi

    cat >/etc/sysctl.d/99-vpn-tune.conf <<'EOF'
vm.swappiness=10
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.ip_forward=1
EOF
    sysctl --system >/dev/null 2>&1 || true
}

#########################
# Prep & Dependencies
#########################
prep_system() {
    info "Memperbarui sistem dan memasang paket dasar..."
    apt-get update -y
    apt-get install -y curl wget sudo git lsof socat cron jq unzip tar gnupg \
        ca-certificates build-essential cmake openssl uuid-runtime \
        htop net-tools dnsutils iproute2 iptables-persistent python3
}

#########################
# OpenSSH
#########################
install_openssh() {
    info "Mengonfigurasi OpenSSH..."
    apt-get install -y openssh-server
    sed -i "s/^#\?Port .*/Port ${SSH_PORT}/" /etc/ssh/sshd_config
    systemctl enable --now ssh
}

#########################
# BadVPN UDPGW (Multi-port 7100, 7200, 7300)
#########################
install_badvpn() {
    info "Memasang BadVPN UDPGW untuk port ${BADVPN_PORTS[*]}..."
    if [[ ! -f /usr/local/bin/badvpn-udpgw ]]; then
        rm -rf /opt/badvpn-build
        mkdir -p /opt/badvpn-build
        git clone --depth 1 https://github.com/ambrop72/badvpn.git /opt/badvpn-build
        mkdir -p /opt/badvpn-build/build
        cd /opt/badvpn-build/build
        cmake .. -DBUILD_NOTHING_BY_DEFAULT=1 -DBUILD_UDPGW=1
        # Gunakan -j1 agar hemat RAM saat kompilasi di VPS 1GB
        make -j1
        install -m 755 udpgw/badvpn-udpgw /usr/local/bin/badvpn-udpgw
        cd /root && rm -rf /opt/badvpn-build
    fi

    cat >/etc/systemd/system/badvpn@.service <<'EOF'
[Unit]
Description=BadVPN UDPGW Service on port %i
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/badvpn-udpgw --listen-addr 127.0.0.1:%i --max-clients 512 --max-connections-for-client 10
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    for port in "${BADVPN_PORTS[@]}"; do
        systemctl enable --now "badvpn@${port}.service"
    done
    info "BadVPN aktif pada port: ${BADVPN_PORTS[*]}"
}

#########################
# Self-Signed Fallback Cert (Agar Xray langsung jalan sebelum domain diset)
#########################
generate_fallback_cert() {
    mkdir -p /etc/ssl/certs /etc/ssl/private
    if [[ ! -f "$CERT_CRT" || ! -f "$CERT_KEY" ]]; then
        info "Membuat sertifikat TLS sementara..."
        openssl req -x509 -nodes -days 3650 -newkey ec:<(openssl ecparam -name prime256v1) \
            -keyout "$CERT_KEY" -out "$CERT_CRT" -subj "/CN=localhost" >/dev/null 2>&1
    fi
}

#########################
# Xray-core (VLESS, VMess, Trojan, SSH WS)
#########################
install_xray() {
    info "Memasang Xray-core (All-in-One: VLESS, VMess, Trojan, SSH WS)..."
    local arch="64"
    [[ "$(uname -m)" == "aarch64" ]] && arch="arm64-v8a"

    local xray_ver
    xray_ver=$(curl -fsSL https://api.github.com/repos/XTLS/Xray-core/releases/latest | jq -r .tag_name)
    mkdir -p /tmp/xray && cd /tmp/xray
    curl -fsSL "https://github.com/XTLS/Xray-core/releases/download/${xray_ver}/Xray-linux-${arch}.zip" -o xray.zip
    unzip -o xray.zip >/dev/null
    install -m 755 xray /usr/local/bin/xray
    mkdir -p /etc/xray /var/log/xray
    cd /root && rm -rf /tmp/xray

    generate_fallback_cert

    # Konfigurasi Xray dengan VLESS fallbacks ke path WS masing-masing protokol
    cat >/etc/xray/config.json <<EOF
{
  "log": {
    "access": "/var/log/xray/access.log",
    "error": "/var/log/xray/error.log",
    "loglevel": "warning"
  },
  "inbounds": [
    {
      "tag": "main-tls",
      "port": ${PORT_TLS},
      "protocol": "vless",
      "settings": {
        "clients": [],
        "decryption": "none",
        "fallbacks": [
          { "path": "/vless", "dest": 10001 },
          { "path": "/vmess", "dest": 10002 },
          { "path": "/trojan", "dest": 10003 },
          { "path": "/ssh", "dest": 10004 }
        ]
      },
      "streamSettings": {
        "network": "tcp",
        "security": "tls",
        "tlsSettings": {
          "alpn": ["h2", "http/1.1"],
          "certificates": [
            {
              "certificateFile": "${CERT_CRT}",
              "keyFile": "${CERT_KEY}"
            }
          ]
        }
      }
    },
    {
      "tag": "http-ws",
      "port": ${PORT_HTTP},
      "protocol": "dokodemo-door",
      "settings": {
        "address": "127.0.0.1",
        "port": 10004,
        "network": "tcp"
      },
      "streamSettings": {
        "network": "ws",
        "wsSettings": { "path": "/ssh" }
      }
    },
    {
      "tag": "vless-ws",
      "listen": "127.0.0.1",
      "port": 10001,
      "protocol": "vless",
      "settings": {
        "clients": [],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "ws",
        "wsSettings": { "path": "/vless" }
      }
    },
    {
      "tag": "vmess-ws",
      "listen": "127.0.0.1",
      "port": 10002,
      "protocol": "vmess",
      "settings": {
        "clients": []
      },
      "streamSettings": {
        "network": "ws",
        "wsSettings": { "path": "/vmess" }
      }
    },
    {
      "tag": "trojan-ws",
      "listen": "127.0.0.1",
      "port": 10003,
      "protocol": "trojan",
      "settings": {
        "clients": []
      },
      "streamSettings": {
        "network": "ws",
        "wsSettings": { "path": "/trojan" }
      }
    },
    {
      "tag": "ssh-ws",
      "listen": "127.0.0.1",
      "port": 10004,
      "protocol": "dokodemo-door",
      "settings": {
        "address": "127.0.0.1",
        "port": ${SSH_PORT},
        "network": "tcp"
      },
      "streamSettings": {
        "network": "ws",
        "wsSettings": { "path": "/ssh" }
      }
    }
  ],
  "outbounds": [
    { "protocol": "freedom", "tag": "direct" },
    { "protocol": "blackhole", "tag": "blocked" }
  ]
}
EOF

    cat >/etc/systemd/system/xray.service <<'EOF'
[Unit]
Description=Xray Service
After=network.target nss-lookup.target

[Service]
User=root
ExecStart=/usr/local/bin/xray run -config /etc/xray/config.json
Restart=always
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable --now xray
}

#########################
# TLS Certs (acme.sh)
#########################
install_acme() {
    info "Memasang acme.sh..."
    if [[ ! -f "$HOME/.acme.sh/acme.sh" ]]; then
        curl -fsSL https://get.acme.sh | sh -s email=admin@localhost
    fi
}

issue_cert() {
    if [[ -z "$DOMAIN" ]]; then
        err "Domain kosong! Set domain terlebih dahulu."
        return 1
    fi

    info "Menghentikan sementara Xray untuk validasi standalone port 80..."
    systemctl stop xray || true

    "$HOME/.acme.sh/acme.sh" --set-default-ca --server letsencrypt
    "$HOME/.acme.sh/acme.sh" --issue -d "$DOMAIN" --standalone -k ec-256 --force
    "$HOME/.acme.sh/acme.sh" --install-cert -d "$DOMAIN" \
        --key-file "$CERT_KEY" \
        --fullchain-file "$CERT_CRT" \
        --ecc \
        --reloadcmd "systemctl restart xray"

    echo "$DOMAIN" > "$DOMAIN_FILE"
    systemctl start xray
    info "Sertifikat TLS untuk $DOMAIN berhasil dipasang dan terhubung ke Xray!"
}

#########################
# Account Management
#########################
create_ssh_user() {
    local username="$1"
    local days="${2:-30}"
    local passwd
    passwd=$(openssl rand -base64 9 | tr -dc 'a-zA-Z0-9')
    local exp_date
    exp_date=$(date -d "+${days} days" +%F)

    if id "$username" >/dev/null 2>&1; then
        err "User $username sudah ada!"
        return 1
    fi

    useradd -M -N -s /bin/false -e "$exp_date" "$username"
    echo "$username:$passwd" | chpasswd

    local host="${DOMAIN:-$(curl -fsSL ifconfig.me)}"
    echo ""
    echo "========================================"
    echo " SSH & SSH-WS ACCOUNT CREATED"
    echo "========================================"
    echo " Host/Domain : $host"
    echo " Username    : $username"
    echo " Password    : $passwd"
    echo " Expired     : $exp_date ($days hari)"
    echo " Port SSH    : $SSH_PORT"
    echo " Port WS TLS : $PORT_TLS (Path: /ssh)"
    echo " Port WS HTTP: $PORT_HTTP (Path: /ssh)"
    echo " UDPGW Port  : ${BADVPN_PORTS[*]}"
    echo "========================================"
}

create_xray_account() {
    local proto="$1" # vless | vmess | trojan
    local remark="$2"
    local days="${3:-30}"
    local uuid
    uuid=$(uuidgen)
    local exp_date
    exp_date=$(date -d "+${days} days" +%F)
    local host="${DOMAIN:-$(curl -fsSL ifconfig.me)}"
    local email="${remark}_${exp_date}"

    cp /etc/xray/config.json /etc/xray/config.json.bak

    case "$proto" in
        vless)
            jq --arg id "$uuid" --arg email "$email" \
                '(.inbounds[] | select(.tag=="vless-ws") | .settings.clients) += [{"id": $id, "email": $email}]' \
                /etc/xray/config.json > /etc/xray/config.json.tmp && mv /etc/xray/config.json.tmp /etc/xray/config.json
            systemctl restart xray
            local link="vless://${uuid}@${host}:${PORT_TLS}?encryption=none&security=tls&sni=${host}&type=ws&path=%2Fvless#${email}"
            ;;
        vmess)
            jq --arg id "$uuid" --arg email "$email" \
                '(.inbounds[] | select(.tag=="vmess-ws") | .settings.clients) += [{"id": $id, "alterId": 0, "email": $email}]' \
                /etc/xray/config.json > /etc/xray/config.json.tmp && mv /etc/xray/config.json.tmp /etc/xray/config.json
            systemctl restart xray
            local vmess_json
            vmess_json=$(printf '{"v":"2","ps":"%s","add":"%s","port":"%s","id":"%s","aid":"0","net":"ws","type":"none","host":"%s","path":"/vmess","tls":"tls","sni":"%s"}' \
                "$email" "$host" "$PORT_TLS" "$uuid" "$host" "$host" | base64 -w 0)
            local link="vmess://${vmess_json}"
            ;;
        trojan)
            jq --arg pass "$uuid" --arg email "$email" \
                '(.inbounds[] | select(.tag=="trojan-ws") | .settings.clients) += [{"password": $pass, "email": $email}]' \
                /etc/xray/config.json > /etc/xray/config.json.tmp && mv /etc/xray/config.json.tmp /etc/xray/config.json
            systemctl restart xray
            local link="trojan://${uuid}@${host}:${PORT_TLS}?security=tls&sni=${host}&type=ws&path=%2Ftrojan#${email}"
            ;;
        *)
            err "Protokol tidak valid."
            return 1
            ;;
    esac

    echo ""
    echo "========================================"
    echo " XRAY ${proto^^} ACCOUNT CREATED"
    echo "========================================"
    echo " Remark   : $remark"
    echo " Domain   : $host"
    echo " Port TLS : $PORT_TLS"
    echo " UUID/Pass: $uuid"
    echo " Path WS  : /${proto}"
    echo " Expired  : $exp_date ($days hari)"
    echo "----------------------------------------"
    echo " Link Import:"
    echo " $link"
    echo "========================================"
}

#########################
# Utilities & Maintenance
#########################
check_services() {
    echo "=== Status Layanan ==="
    for svc in ssh xray; do
        printf "%-18s : %s\n" "$svc" "$(systemctl is-active "$svc" 2>/dev/null || echo inactive)"
    done
    for port in "${BADVPN_PORTS[@]}"; do
        printf "%-18s : %s\n" "badvpn@$port" "$(systemctl is-active "badvpn@$port" 2>/dev/null || echo inactive)"
    done
}

restart_all() {
    info "Merestart seluruh layanan..."
    systemctl restart ssh xray
    for port in "${BADVPN_PORTS[@]}"; do
        systemctl restart "badvpn@$port"
    done
    info "Semua layanan telah direstart."
}

speedtest_vps() {
    info "Menjalankan speedtest..."
    curl -fsSL https://raw.githubusercontent.com/sivel/speedtest-cli/master/speedtest.py | python3 - --simple || warn "Speedtest gagal."
}

backup_all() {
    local out="/root/vpn_backup_$(date +%F_%H%M%S).tar.gz"
    tar czf "$out" /etc/xray /etc/ssh /etc/ssl/certs/xray.crt /etc/ssl/private/xray.key /etc/passwd /etc/shadow --warning=no-file-changed 2>/dev/null || true
    info "Backup tersimpan di: $out"
}

restore_backup() {
    local file="$1"
    if [[ -f "$file" ]]; then
        tar xzf "$file" -C /
        restart_all
        info "Restore berhasil."
    else
        err "File backup tidak ditemukan."
    fi
}

auto_reboot_setup() {
    info "Mengatur auto-reboot harian pukul 04:00..."
    (crontab -l 2>/dev/null | grep -v '/sbin/reboot'; echo "0 4 * * * /sbin/reboot") | crontab -
    info "Auto-reboot aktif."
}

change_domain() {
    read -rp "Masukkan Domain (pastikan A record mengarah ke IP VPS ini): " d
    if [[ -n "$d" ]]; then
        DOMAIN="$d"
        issue_cert || warn "Gagal menerbitkan sertifikat. Cek DNS dan pastikan port 80 terbuka."
    fi
}

monitor_vps() {
    echo "=== Penggunaan Memori & Swap ==="
    free -h
    echo -e "\n=== Top 10 Proses (RAM) ==="
    ps aux --sort=-%mem | head -n 11
    echo -e "\n=== Penggunaan Disk ==="
    df -h /
}

#########################
# Installer Main
#########################
setup_autostart_menu() {
    info "Mengatur auto-menu saat login SSH..."
    cp -f "$0" /usr/local/bin/vpn-menu 2>/dev/null || true
    chmod +x /usr/local/bin/vpn-menu 2>/dev/null || true
    ln -sf /usr/local/bin/vpn-menu /usr/local/bin/menu
    if ! grep -q "vpn-menu" /root/.bashrc; then
        cat >>/root/.bashrc <<'EOF'

# Auto-start VPN Menu pada sesi SSH interaktif
if [[ $- == *i* ]] && [[ -x /usr/local/bin/vpn-menu ]]; then
    /usr/local/bin/vpn-menu
fi
EOF
    fi
}

main_install() {
    check_root
    detect_os
    setup_swap_and_sysctl
    prep_system
    install_openssh
    install_badvpn
    install_xray
    install_acme
    auto_reboot_setup
    setup_autostart_menu
    info "Instalasi dasar selesai! Silakan pilih menu 9 (Change Domain) untuk memasang SSL TLS."
}

#########################
# CLI Menu
#########################
menu() {
    check_root
    while true; do
        clear
        echo "=========================================="
        echo "      VPN AUTO INSTALLER - MENU CLI       "
        echo " Domain Aktif: ${DOMAIN:-Belum diset}"
        echo "=========================================="
        echo " 1. Install Base (Wajib pertama kali)"
        echo " 2. Cek Status Layanan"
        echo " 3. Restart Semua Layanan"
        echo " 4. Buat Akun SSH & SSH-WS"
        echo " 5. Buat Akun VLESS WS TLS"
        echo " 6. Buat Akun VMess WS TLS"
        echo " 7. Buat Akun Trojan WS TLS"
        echo " 8. Monitor RAM, Swap & Disk VPS"
        echo " 9. Set / Ganti Domain (Terbitkan SSL)"
        echo "10. Backup Konfigurasi & Akun"
        echo "11. Restore Backup"
        echo "12. Speedtest VPS"
        echo " 0. Keluar"
        echo "=========================================="
        read -rp "Pilih menu [0-12]: " opt
        case "$opt" in
            1) main_install; read -rp "Tekan Enter..." ;;
            2) check_services; read -rp "Tekan Enter..." ;;
            3) restart_all; read -rp "Tekan Enter..." ;;
            4) read -rp "Username SSH: " u; read -rp "Masa aktif (hari): " d; create_ssh_user "$u" "$d"; read -rp "Tekan Enter..." ;;
            5) read -rp "Nama/Remark VLESS: " r; read -rp "Masa aktif (hari): " d; create_xray_account "vless" "$r" "$d"; read -rp "Tekan Enter..." ;;
            6) read -rp "Nama/Remark VMess: " r; read -rp "Masa aktif (hari): " d; create_xray_account "vmess" "$r" "$d"; read -rp "Tekan Enter..." ;;
            7) read -rp "Nama/Remark Trojan: " r; read -rp "Masa aktif (hari): " d; create_xray_account "trojan" "$r" "$d"; read -rp "Tekan Enter..." ;;
            8) monitor_vps; read -rp "Tekan Enter..." ;;
            9) change_domain; read -rp "Tekan Enter..." ;;
            10) backup_all; read -rp "Tekan Enter..." ;;
            11) read -rp "Path file backup (.tar.gz): " f; restore_backup "$f"; read -rp "Tekan Enter..." ;;
            12) speedtest_vps; read -rp "Tekan Enter..." ;;
            0) exit 0 ;;
            *) warn "Pilihan tidak valid"; sleep 1 ;;
        esac
    done
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    menu
fi
