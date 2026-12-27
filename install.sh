#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# VPN AUTO INSTALLER (Lightweight - 1GB RAM VPS Optimized)
# Stack: OpenSSH, BadVPN UDPGW (7100-7300), Xray-core (WS TLS/Non-TLS & gRPC)
# ==============================================================================

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

XRAY_DIR="/etc/xray"
XRAY_CONF="${XRAY_DIR}/config.json"
DOMAIN_FILE="${XRAY_DIR}/domain"
EXP_DB="${XRAY_DIR}/accounts.db"
CF_ENV="${XRAY_DIR}/cf.env"
CERT_FILE="/etc/ssl/certs/xray.crt"
KEY_FILE="/etc/ssl/private/xray.key"

info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
error() { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

check_root() {
    if [[ $EUID -ne 0 ]]; then
        error "Skrip ini wajib dijalankan sebagai root (sudo bash install.sh)."
    fi
}

get_domain() {
    if [[ -f "$DOMAIN_FILE" ]] && [[ -s "$DOMAIN_FILE" ]]; then
        cat "$DOMAIN_FILE"
    else
        curl -s4 ifconfig.me || hostname -I | awk '{print $1}'
    fi
}

setup_swap_and_sysctl() {
    info "Memeriksa Swap dan optimasi jaringan (TCP BBR & RAM 1GB)..."
    if [[ $(swapon --show | wc -l) -eq 0 ]]; then
        info "Membuat Swapfile 2GB untuk mencegah Out-Of-Memory..."
        fallocate -l 2G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=2048
        chmod 600 /swapfile
        mkswap /swapfile
        if swapon /swapfile 2>/dev/null; then
            grep -q '/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
        else
            warn "Swap tidak didukung di kontainer ini, melewati..."
            rm -f /swapfile
        fi
    fi

    cat >/etc/sysctl.d/99-vpn-tuning.conf <<'EOF'
vm.swappiness=20
vm.vfs_cache_pressure=50
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr
net.ipv4.ip_forward=1
net.ipv4.tcp_fastopen=3
net.core.rmem_max=16777216
net.core.wmem_max=16777216
EOF
    sysctl --system >/dev/null 2>&1 || true

    sed -i -E 's/^#?SystemMaxUse=.*/SystemMaxUse=50M/' /etc/systemd/journald.conf 2>/dev/null || true
    journalctl --vacuum-size=50M >/dev/null 2>&1 || true
    systemctl restart systemd-journald >/dev/null 2>&1 || true
    systemctl disable --now fwupd multipathd ModemManager 2>/dev/null || true
}

install_gotop() {
    if ! command -v gotop &>/dev/null; then
        info "Memasang gotop real-time monitor..."
        local arch ver
        case "$(uname -m)" in
            x86_64|amd64) arch="amd64" ;;
            aarch64|arm64) arch="arm64" ;;
            *) warn "Arsitektur $(uname -m) tidak didukung gotop."; return 1 ;;
        esac

        ver=$(curl -s https://api.github.com/repos/xxxserxxx/gotop/releases/latest | grep '"tag_name":' | sed -E 's/.*"([^"]+)".*/\1/' || true)
        ver=${ver:-v4.2.0}
        local ver_clean="${ver#v}"

        if wget -q "https://github.com/xxxserxxx/gotop/releases/download/${ver}/gotop_${ver}_linux_${arch}.deb" -O /tmp/gotop.deb 2>/dev/null || \
           wget -q "https://github.com/xxxserxxx/gotop/releases/download/${ver}/gotop_v${ver_clean}_linux_${arch}.deb" -O /tmp/gotop.deb 2>/dev/null; then
            dpkg -i /tmp/gotop.deb >/dev/null 2>&1 || true
            rm -f /tmp/gotop.deb
        fi
    fi

    mkdir -p /root/.config/gotop
    cat >/root/.config/gotop/green.json <<'EOF'
{
  "Fg": 2,
  "Bg": 0,
  "BorderLabel": 10,
  "BorderLine": 2,
  "CPULines": [10, 2],
  "MemLines": [10, 2],
  "ProcCursor": 10
}
EOF
}

install_dependencies() {
    info "Memperbarui sistem dan memasang paket dasar..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -y
    apt-get install -y --no-install-recommends \
        curl wget sudo git lsof socat cron jq unzip tar gnupg2 \
        ca-certificates build-essential cmake openssl uuid-runtime \
        htop net-tools dnsutils iproute2 iptables-persistent python3
    install_gotop || true
}

setup_openssh() {
    info "Mengonfigurasi OpenSSH..."
    apt-get install -y openssh-server
    cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak
    sed -i 's/^#\?Port .*/Port 22/' /etc/ssh/sshd_config
    sed -i 's/^#\?PermitRootLogin .*/PermitRootLogin yes/' /etc/ssh/sshd_config
    sed -i 's/^#\?PasswordAuthentication .*/PasswordAuthentication yes/' /etc/ssh/sshd_config
    grep -q "^/bin/false$" /etc/shells || echo "/bin/false" >> /etc/shells
    systemctl enable --now ssh 2>/dev/null || systemctl enable --now sshd 2>/dev/null || true
    systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
}

install_badvpn() {
    info "Memasang BadVPN UDPGW untuk port 7100 7200 7300..."
    if [[ ! -x /usr/local/bin/badvpn-udpgw ]]; then
        cd /tmp
        rm -rf badvpn
        git clone --depth 1 https://github.com/ambrop72/badvpn.git
        mkdir -p badvpn/build && cd badvpn/build
        cmake .. -DBUILD_NOTHING_BY_DEFAULT=1 -DBUILD_UDPGW=1
        make -j"$(nproc)"
        install -m 755 udpgw/badvpn-udpgw /usr/local/bin/badvpn-udpgw
        cd /root && rm -rf /tmp/badvpn
    fi

    cat >/etc/systemd/system/badvpn-udpgw@.service <<'EOF'
[Unit]
Description=BadVPN UDPGW on port %i
After=network.target

[Service]
Type=simple
ExecStart=/usr/local/bin/badvpn-udpgw --listen-addr 127.0.0.1:%i --max-clients 512 --max-connections-for-client 8
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    for port in 7100 7200 7300; do
        systemctl enable --now "badvpn-udpgw@${port}.service" 2>/dev/null || true
    done
    info "BadVPN aktif pada port: 7100 7200 7300"
}

generate_xray_config() {
    mkdir -p "$XRAY_DIR" /var/log/xray /etc/ssl/certs /etc/ssl/private
    touch "$EXP_DB" /var/log/xray/access.log /var/log/xray/error.log
    chmod -R 777 /var/log/xray

    if [[ ! -f "$CERT_FILE" ]] || [[ ! -f "$KEY_FILE" ]]; then
        openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
            -keyout "$KEY_FILE" -out "$CERT_FILE" \
            -subj "/CN=localhost" >/dev/null 2>&1
    fi
    chmod 644 "$CERT_FILE" 2>/dev/null || true
    chmod 600 "$KEY_FILE" 2>/dev/null || true

    local default_uuid
    default_uuid=$(uuidgen)

    cat >"$XRAY_CONF" <<EOF
{
  "log": {
    "loglevel": "warning",
    "access": "/var/log/xray/access.log",
    "error": "/var/log/xray/error.log"
  },
  "inbounds": [
    {
      "tag": "tls-dispatcher",
      "port": 443,
      "protocol": "vless",
      "settings": {
        "clients": [],
        "decryption": "none",
        "fallbacks": [
          { "path": "/vless", "dest": 10000 },
          { "path": "/vmess", "dest": 10001 },
          { "path": "/trojan", "dest": 10002 },
          { "path": "/ssh", "dest": 22 },
          { "alpn": "h2", "dest": 10003 },
          { "dest": 22 }
        ]
      },
      "streamSettings": {
        "network": "tcp",
        "security": "tls",
        "tlsSettings": {
          "alpn": ["h2", "http/1.1"],
          "certificates": [
            {
              "certificateFile": "/etc/ssl/certs/xray.crt",
              "keyFile": "/etc/ssl/private/xray.key"
            }
          ]
        }
      }
    },
    {
      "tag": "http-dispatcher",
      "port": 80,
      "protocol": "vless",
      "settings": {
        "clients": [],
        "decryption": "none",
        "fallbacks": [
          { "path": "/vless", "dest": 20000 },
          { "path": "/vmess", "dest": 20001 },
          { "path": "/trojan", "dest": 20002 },
          { "path": "/ssh", "dest": 22 },
          { "dest": 22 }
        ]
      },
      "streamSettings": {
        "network": "tcp",
        "security": "none"
      }
    },
    {
      "tag": "vless-ws-tls",
      "listen": "127.0.0.1",
      "port": 10000,
      "protocol": "vless",
      "settings": {
        "clients": [
          { "id": "${default_uuid}", "email": "default-vless" }
        ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "ws",
        "security": "none",
        "wsSettings": { "path": "/vless" }
      }
    },
    {
      "tag": "vmess-ws-tls",
      "listen": "127.0.0.1",
      "port": 10001,
      "protocol": "vmess",
      "settings": {
        "clients": [
          { "id": "${default_uuid}", "alterId": 0, "email": "default-vmess" }
        ]
      },
      "streamSettings": {
        "network": "ws",
        "security": "none",
        "wsSettings": { "path": "/vmess" }
      }
    },
    {
      "tag": "trojan-ws-tls",
      "listen": "127.0.0.1",
      "port": 10002,
      "protocol": "trojan",
      "settings": {
        "clients": [
          { "password": "${default_uuid}", "email": "default-trojan" }
        ]
      },
      "streamSettings": {
        "network": "ws",
        "security": "none",
        "wsSettings": { "path": "/trojan" }
      }
    },
    {
      "tag": "grpc-dispatcher",
      "listen": "127.0.0.1",
      "port": 10003,
      "protocol": "vless",
      "settings": {
        "clients": [],
        "decryption": "none",
        "fallbacks": [
          { "path": "/vless-grpc", "dest": 10011 },
          { "path": "/vmess-grpc", "dest": 10012 },
          { "path": "/trojan-grpc", "dest": 10013 }
        ]
      },
      "streamSettings": {
        "network": "tcp",
        "security": "none"
      }
    },
    {
      "tag": "vless-grpc",
      "listen": "127.0.0.1",
      "port": 10011,
      "protocol": "vless",
      "settings": {
        "clients": [
          { "id": "${default_uuid}", "email": "default-vless" }
        ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "grpc",
        "security": "none",
        "grpcSettings": { "serviceName": "vless-grpc" }
      }
    },
    {
      "tag": "vmess-grpc",
      "listen": "127.0.0.1",
      "port": 10012,
      "protocol": "vmess",
      "settings": {
        "clients": [
          { "id": "${default_uuid}", "alterId": 0, "email": "default-vmess" }
        ]
      },
      "streamSettings": {
        "network": "grpc",
        "security": "none",
        "grpcSettings": { "serviceName": "vmess-grpc" }
      }
    },
    {
      "tag": "trojan-grpc",
      "listen": "127.0.0.1",
      "port": 10013,
      "protocol": "trojan",
      "settings": {
        "clients": [
          { "password": "${default_uuid}", "email": "default-trojan" }
        ]
      },
      "streamSettings": {
        "network": "grpc",
        "security": "none",
        "grpcSettings": { "serviceName": "trojan-grpc" }
      }
    },
    {
      "tag": "vless-ws-ntls",
      "listen": "127.0.0.1",
      "port": 20000,
      "protocol": "vless",
      "settings": {
        "clients": [
          { "id": "${default_uuid}", "email": "default-vless" }
        ],
        "decryption": "none",
        "fallbacks": [
          { "path": "/ssh", "dest": 22 },
          { "path": "/vmess", "dest": 20001 },
          { "path": "/trojan", "dest": 20002 },
          { "dest": 22 }
        ]
      },
      "streamSettings": {
        "network": "ws",
        "security": "none",
        "wsSettings": { "path": "/vless" }
      }
    },
    {
      "tag": "vmess-ws-ntls",
      "listen": "127.0.0.1",
      "port": 20001,
      "protocol": "vmess",
      "settings": {
        "clients": [
          { "id": "${default_uuid}", "alterId": 0, "email": "default-vmess" }
        ]
      },
      "streamSettings": {
        "network": "ws",
        "security": "none",
        "wsSettings": { "path": "/vmess" }
      }
    },
    {
      "tag": "trojan-ws-ntls",
      "listen": "127.0.0.1",
      "port": 20002,
      "protocol": "trojan",
      "settings": {
        "clients": [
          { "password": "${default_uuid}", "email": "default-trojan" }
        ]
      },
      "streamSettings": {
        "network": "ws",
        "security": "none",
        "wsSettings": { "path": "/trojan" }
      }
    }
  ],
  "outbounds": [
    { "protocol": "freedom", "tag": "direct" },
    { "protocol": "blackhole", "tag": "blocked" }
  ],
  "routing": {
    "rules": [
      { "type": "field", "ip": ["geoip:private"], "outboundTag": "blocked" }
    ]
  }
}
EOF
}

install_xray() {
    info "Memasang Xray-core (All-in-One: WS TLS/Non-TLS, gRPC, SSH WS)..."
    local arch
    case "$(uname -m)" in
        x86_64|amd64) arch="64" ;;
        aarch64|arm64) arch="arm64-v8a" ;;
        *) error "Arsitektur $(uname -m) tidak didukung." ;;
    esac

    local tmp_dir
    tmp_dir=$(mktemp -d)
    wget -qO "${tmp_dir}/xray.zip" "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-${arch}.zip"
    unzip -q "${tmp_dir}/xray.zip" -d "${tmp_dir}"
    install -m 755 "${tmp_dir}/xray" /usr/local/bin/xray
    mkdir -p /usr/local/share/xray
    install -m 644 "${tmp_dir}/geoip.dat" /usr/local/share/xray/geoip.dat
    install -m 644 "${tmp_dir}/geosite.dat" /usr/local/share/xray/geosite.dat
    rm -rf "$tmp_dir"

    mkdir -p /var/log/xray /etc/ssl/certs /etc/ssl/private
    touch /var/log/xray/access.log /var/log/xray/error.log
    chmod -R 777 /var/log/xray

    [[ -f "$XRAY_CONF" ]] || generate_xray_config

    cat >/etc/systemd/system/xray.service <<'EOF'
[Unit]
Description=Xray Service
Documentation=https://github.com/xtls
After=network.target nss-lookup.target

[Service]
User=root
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
Environment=GOMEMLIMIT=350MiB
ExecStart=/usr/local/bin/xray run -config /etc/xray/config.json
Restart=on-failure
RestartPreventExitStatus=23
LimitNPROC=10000
LimitNOFILE=1000000

[Install]
WantedBy=multi-user.target
EOF

    mkdir -p /etc/systemd/system/xray.service.d
    cat >/etc/systemd/system/xray.service.d/memlimit.conf <<'EOF'
[Service]
Environment="GOMEMLIMIT=350MiB"
EOF

    systemctl daemon-reload
    systemctl enable --now xray 2>/dev/null || true
}

install_acme_and_ssl() {
    info "Memasang acme.sh..."
    if [[ ! -f /root/.acme.sh/acme.sh ]]; then
        curl -s https://get.acme.sh | sh -s email="admin@arkhanet.biz.id"
    fi
}

change_domain() {
    read -rp "Masukkan Domain baru (contoh: cf.arkhanet.biz.id): " domain
    [[ -z "$domain" ]] && { warn "Domain tidak boleh kosong."; return; }

    echo ""
    echo "Pilih Metode Penerbitan SSL:"
    echo "  1) HTTP Standalone (Single Domain - Tanpa API Cloudflare)"
    echo "  2) Cloudflare DNS-01 (Support Wildcard *.${domain})"
    read -rp "Pilih metode [1-2]: " ssl_mode
    ssl_mode=${ssl_mode:-2}

    install_acme_and_ssl
    mkdir -p "$XRAY_DIR" /etc/ssl/certs /etc/ssl/private

    /root/.acme.sh/acme.sh --set-default-ca --server letsencrypt
    /root/.acme.sh/acme.sh --register-account -m "admin@${domain}" --server letsencrypt 2>/dev/null || true

    local issue_ok=0
    if [[ "$ssl_mode" == "2" ]]; then
        if [[ -s "$CF_ENV" ]]; then
            info "Memuat kredensial Cloudflare tersimpan dari ${CF_ENV}..."
            set -a
            # shellcheck disable=SC1090
            source "$CF_ENV"
            set +a
        else
            echo ""
            echo "--- Konfigurasi Cloudflare API ---"
            echo "  1) API Token (Zone:DNS:Edit - Direkomendasikan)"
            echo "  2) Global API Key + Email Akun"
            read -rp "Pilih jenis kredensial [1-2]: " cf_type
            cf_type=${cf_type:-1}

            if [[ "$cf_type" == "2" ]]; then
                read -rp "Masukkan Email Cloudflare     : " cf_email
                read -rp "Masukkan Global API Key       : " cf_key
                export CF_Email="$cf_email"
                export CF_Key="$cf_key"
                printf 'CF_Email="%s"\nCF_Key="%s"\n' "$cf_email" "$cf_key" > "$CF_ENV"
            else
                read -rp "Masukkan Cloudflare API Token : " cf_token
                export CF_Token="$cf_token"
                printf 'CF_Token="%s"\n' "$cf_token" > "$CF_ENV"
            fi
            chmod 600 "$CF_ENV"
            info "Kredensial disimpan ke ${CF_ENV} untuk penggunaan berikutnya."
        fi

        info "Menerbitkan sertifikat Wildcard untuk ${domain} & *.${domain}..."
        if /root/.acme.sh/acme.sh --issue --dns dns_cf -d "$domain" -d "*.$domain" --force; then
            issue_ok=1
        fi
    else
        systemctl stop xray 2>/dev/null || true
        if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
            ufw allow 80/tcp >/dev/null 2>&1 || true
            ufw allow 443/tcp >/dev/null 2>&1 || true
        fi

        info "Menerbitkan sertifikat Standalone untuk ${domain}..."
        if /root/.acme.sh/acme.sh --issue -d "$domain" --standalone --force; then
            issue_ok=1
        fi
    fi

    if [[ "$issue_ok" -eq 1 ]]; then
        /root/.acme.sh/acme.sh --install-cert -d "$domain" \
            --fullchain-file "$CERT_FILE" \
            --key-file "$KEY_FILE" \
            --reloadcmd "chmod 644 $CERT_FILE && chmod 600 $KEY_FILE && systemctl restart xray 2>/dev/null || true"
        chmod 644 "$CERT_FILE"
        chmod 600 "$KEY_FILE"
        echo "$domain" > "$DOMAIN_FILE"
        info "SSL berhasil diterbitkan dan dipasang untuk: ${domain}"
        openssl x509 -in "$CERT_FILE" -noout -text | grep -A1 "Subject Alternative Name" || true
    else
        warn "Penerbitan SSL gagal! Periksa pointing DNS, kredensial API, atau port 80."
    fi

    systemctl restart xray 2>/dev/null || true
}

setup_cron_jobs() {
    info "Mengatur auto-reboot (04:00), pembersih akun (00:05), dan auto-backup Telegram (02:00)..."
    cat >/usr/local/bin/vpn-cleaner <<'EOF'
#!/usr/bin/env bash
TODAY=$(date +%Y-%m-%d)
EXP_DB="/etc/xray/accounts.db"
XRAY_CONF="/etc/xray/config.json"
CHANGED=0

[[ -f "$EXP_DB" ]] || exit 0
TMP_DB=$(mktemp)

while IFS='|' read -r proto user exp_date; do
    [[ -z "$proto" ]] && continue
    if [[ "$exp_date" < "$TODAY" ]]; then
        if [[ "$proto" == "ssh" ]]; then
            userdel -f "$user" 2>/dev/null || true
        else
            for tag in "${proto}-ws-tls" "${proto}-ws-ntls" "${proto}-grpc"; do
                jq --arg tag "$tag" --arg email "$user" \
                   '(.inbounds[] | select(.tag == $tag) | .settings.clients) |= map(select(.email != $email))' \
                   "$XRAY_CONF" > "${XRAY_CONF}.tmp" && mv "${XRAY_CONF}.tmp" "$XRAY_CONF"
            done
            CHANGED=1
        fi
    else
        echo "${proto}|${user}|${exp_date}" >> "$TMP_DB"
    fi
done < "$EXP_DB"

mv "$TMP_DB" "$EXP_DB"
if [[ "$CHANGED" -eq 1 ]]; then
    systemctl restart xray 2>/dev/null || true
fi
EOF
    chmod +x /usr/local/bin/vpn-cleaner

    cat >/usr/local/bin/auto-backup-tg <<'EOF'
#!/usr/bin/env bash
CONF="/etc/vpn-backup/telegram.conf"
LOG_FILE="/etc/vpn-backup/tg_history.log"
DOMAIN_FILE="/etc/xray/domain"
MAX_AGE=$((14 * 86400))
NOW=$(date +%s)

[[ ! -f "$CONF" ]] && exit 0
source "$CONF"
touch "$LOG_FILE"

FNAME="vpn-backup-$(date +%Y%m%d-%H%M%S).tar.gz"
BKP_FILE="/root/${FNAME}"
tar -czf "$BKP_FILE" /etc/xray /etc/ssl/certs/xray.crt /etc/ssl/private/xray.key /root/.acme.sh /etc/vpn-backup 2>/dev/null || true

RESP=$(curl -s -F document=@"$BKP_FILE" \
    -F caption="📦 Auto Backup $(hostname) | $(cat "$DOMAIN_FILE" 2>/dev/null || echo '-') | $(date '+%Y-%m-%d %H:%M')" \
    "https://api.telegram.org/bot${BOT_TOKEN}/sendDocument?chat_id=${CHAT_ID}")
MSG_ID=$(echo "$RESP" | jq -r '.result.message_id // empty')

if [[ -n "$MSG_ID" ]]; then
    echo "${NOW}|${MSG_ID}" >> "$LOG_FILE"
fi

rm -f "$BKP_FILE"

TMP_LOG="${LOG_FILE}.tmp"
> "$TMP_LOG"
while IFS="|" read -r TS OLD_ID; do
    [[ -z "$TS" ]] && continue
    if (( NOW - TS > MAX_AGE )); then
        curl -s "https://api.telegram.org/bot${BOT_TOKEN}/deleteMessage?chat_id=${CHAT_ID}&message_id=${OLD_ID}" >/dev/null
    else
        echo "${TS}|${OLD_ID}" >> "$TMP_LOG"
    fi
done < "$LOG_FILE"
mv "$TMP_LOG" "$LOG_FILE"
EOF
    chmod +x /usr/local/bin/auto-backup-tg

    cat >/etc/cron.d/vpn-maintenance <<'EOF'
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin
5 0 * * * root /usr/local/bin/vpn-cleaner >/dev/null 2>&1
0 2 * * * root /usr/local/bin/auto-backup-tg >/dev/null 2>&1
0 4 * * * root /sbin/reboot
EOF
    systemctl restart cron 2>/dev/null || service cron restart 2>/dev/null || true
}

setup_autostart_menu() {
    info "Mengatur perintah 'menu' dan auto-menu saat login SSH..."
    cp -f "$0" /usr/local/bin/vpn-menu 2>/dev/null || true
    chmod +x /usr/local/bin/vpn-menu 2>/dev/null || true
    ln -sf /usr/local/bin/vpn-menu /usr/local/bin/menu

    if ! grep -q "vpn-menu" /root/.bashrc 2>/dev/null; then
        cat >>/root/.bashrc <<'EOF'

# Auto-start VPN Menu pada sesi SSH interaktif
if [[ $- == *i* ]] && [[ -x /usr/local/bin/vpn-menu ]]; then
    /usr/local/bin/vpn-menu
fi
EOF
    fi
}

create_ssh_user() {
    read -rp "Username SSH: " username
    [[ -z "$username" ]] && { warn "Username kosong."; return; }
    if id "$username" &>/dev/null; then
        warn "Username '$username' sudah ada!"
        return
    fi
    read -rp "Password SSH: " password
    read -rp "Masa aktif (hari): " days
    days=${days:-30}

    local exp_date domain
    exp_date=$(date -d "+${days} days" +%Y-%m-%d)
    domain=$(get_domain)

    useradd -M -N -s /bin/false -e "$exp_date" "$username"
    echo "${username}:${password}" | chpasswd
    mkdir -p "$XRAY_DIR"
    echo "ssh|${username}|${exp_date}" >> "$EXP_DB"

    echo -e "\n=========================================="
    echo -e "          SSH & SSH-WS ACCOUNT"
    echo -e "=========================================="
    echo -e "Host / Domain : ${domain}"
    echo -e "Username      : ${username}"
    echo -e "Password      : ${password}"
    echo -e "SSH Plain     : 22"
    echo -e "SSH WS TLS    : 443 (Path: /ssh)"
    echo -e "SSH WS HTTP   : 80  (Path: /ssh)"
    echo -e "BadVPN UDPGW  : 7100, 7200, 7300"
    echo -e "Expired       : ${exp_date} (${days} hari)"
    echo -e "=========================================="
}

add_xray_client() {
    local proto=$1
    read -rp "Nama/Remark ${proto^^}: " remark
    [[ -z "$remark" ]] && { warn "Remark tidak boleh kosong."; return; }
    if grep -q "^${proto}|${remark}|" "$EXP_DB" 2>/dev/null; then
        warn "Akun ${proto^^} dengan remark '${remark}' sudah ada!"
        return
    fi
    read -rp "Masa aktif (hari): " days
    days=${days:-30}

    local uuid exp_date domain
    uuid=$(uuidgen)
    exp_date=$(date -d "+${days} days" +%Y-%m-%d)
    domain=$(get_domain)

    if [[ "$proto" == "vless" ]]; then
        for tag in vless-ws-tls vless-ws-ntls vless-grpc; do
            jq --arg tag "$tag" --arg id "$uuid" --arg email "$remark" \
               '(.inbounds[] | select(.tag == $tag) | .settings.clients) += [{"id": $id, "email": $email}]' \
               "$XRAY_CONF" > "${XRAY_CONF}.tmp" && mv "${XRAY_CONF}.tmp" "$XRAY_CONF"
        done
    elif [[ "$proto" == "vmess" ]]; then
        for tag in vmess-ws-tls vmess-ws-ntls vmess-grpc; do
            jq --arg tag "$tag" --arg id "$uuid" --arg email "$remark" \
               '(.inbounds[] | select(.tag == $tag) | .settings.clients) += [{"id": $id, "alterId": 0, "email": $email}]' \
               "$XRAY_CONF" > "${XRAY_CONF}.tmp" && mv "${XRAY_CONF}.tmp" "$XRAY_CONF"
        done
    elif [[ "$proto" == "trojan" ]]; then
        for tag in trojan-ws-tls trojan-ws-ntls trojan-grpc; do
            jq --arg tag "$tag" --arg pass "$uuid" --arg email "$remark" \
               '(.inbounds[] | select(.tag == $tag) | .settings.clients) += [{"password": $pass, "email": $email}]' \
               "$XRAY_CONF" > "${XRAY_CONF}.tmp" && mv "${XRAY_CONF}.tmp" "$XRAY_CONF"
        done
    fi

    echo "${proto}|${remark}|${exp_date}" >> "$EXP_DB"
    systemctl restart xray 2>/dev/null || true

    echo -e "\n=========================================="
    echo -e "        XRAY ${proto^^} ACCOUNT CREATED"
    echo -e "=========================================="
    echo -e "Remark       : ${remark}"
    echo -e "Domain       : ${domain}"
    echo -e "UUID / Pass  : ${uuid}"
    echo -e "Port TLS     : 443 (WS & gRPC)"
    echo -e "Port Non-TLS : 80  (WS HTTP)"
    echo -e "Path WS      : /${proto}"
    echo -e "Service gRPC : ${proto}-grpc"
    echo -e "Expired      : ${exp_date} (${days} hari)"
    echo -e "------------------------------------------"

    if [[ "$proto" == "vless" ]]; then
        echo -e "1) VLESS WS TLS (443):"
        echo -e "vless://${uuid}@${domain}:443?encryption=none&security=tls&sni=${domain}&type=ws&host=${domain}&path=%2Fvless#${remark}_WS_TLS"
        echo -e "\n2) VLESS WS Non-TLS (80):"
        echo -e "vless://${uuid}@${domain}:80?encryption=none&security=none&type=ws&host=${domain}&path=%2Fvless#${remark}_WS_HTTP"
        echo -e "\n3) VLESS gRPC TLS (443):"
        echo -e "vless://${uuid}@${domain}:443?encryption=none&security=tls&sni=${domain}&type=grpc&serviceName=vless-grpc&mode=gun#${remark}_gRPC"
    elif [[ "$proto" == "vmess" ]]; then
        local json_tls json_ntls json_grpc b64_tls b64_ntls b64_grpc
        json_tls=$(jq -nc --arg ps "${remark}_WS_TLS" --arg add "$domain" --arg id "$uuid" \
            '{v:"2",ps:$ps,add:$add,port:"443",id:$id,aid:"0",net:"ws",type:"none",host:$add,path:"/vmess",tls:"tls",sni:$add}')
        json_ntls=$(jq -nc --arg ps "${remark}_WS_HTTP" --arg add "$domain" --arg id "$uuid" \
            '{v:"2",ps:$ps,add:$add,port:"80",id:$id,aid:"0",net:"ws",type:"none",host:$add,path:"/vmess",tls:"none"}')
        json_grpc=$(jq -nc --arg ps "${remark}_gRPC" --arg add "$domain" --arg id "$uuid" \
            '{v:"2",ps:$ps,add:$add,port:"443",id:$id,aid:"0",net:"grpc",type:"gun",host:$add,path:"vmess-grpc",tls:"tls",sni:$add}')
        b64_tls=$(echo -n "$json_tls" | base64 -w 0)
        b64_ntls=$(echo -n "$json_ntls" | base64 -w 0)
        b64_grpc=$(echo -n "$json_grpc" | base64 -w 0)
        echo -e "1) VMess WS TLS (443):\nvmess://${b64_tls}"
        echo -e "\n2) VMess WS Non-TLS (80):\nvmess://${b64_ntls}"
        echo -e "\n3) VMess gRPC TLS (443):\nvmess://${b64_grpc}"
    elif [[ "$proto" == "trojan" ]]; then
        echo -e "1) Trojan WS TLS (443):"
        echo -e "trojan://${uuid}@${domain}:443?security=tls&sni=${domain}&type=ws&host=${domain}&path=%2Ftrojan#${remark}_WS_TLS"
        echo -e "\n2) Trojan WS Non-TLS (80):"
        echo -e "trojan://${uuid}@${domain}:80?security=none&type=ws&host=${domain}&path=%2Ftrojan#${remark}_WS_HTTP"
        echo -e "\n3) Trojan gRPC TLS (443):"
        echo -e "trojan://${uuid}@${domain}:443?security=tls&sni=${domain}&type=grpc&serviceName=trojan-grpc&mode=gun#${remark}_gRPC"
    fi
    echo -e "=========================================="
}

list_and_manage_accounts() {
    echo -e "\n=========================================="
    echo -e "           DAFTAR AKUN TERDAFTAR"
    echo -e "=========================================="
    if [[ ! -s "$EXP_DB" ]]; then
        echo "Belum ada akun yang tercatat."
        return
    fi

    printf "%-4s | %-8s | %-18s | %-12s\n" "No" "Tipe" "Username/Remark" "Expired"
    echo "------------------------------------------"
    local idx=1
    while IFS='|' read -r proto user exp_date; do
        [[ -z "$proto" ]] && continue
        printf "%-4s | %-8s | %-18s | %-12s\n" "$idx" "${proto^^}" "$user" "$exp_date"
        ((idx++))
    done < "$EXP_DB"
    echo "=========================================="
    echo "1) Perpanjang (Renew) Akun"
    echo "2) Hapus Akun"
    echo "0) Kembali"
    read -rp "Pilih aksi [0-2]: " act

    case "$act" in
        1)
            read -rp "Masukkan Username/Remark yang diperpanjang: " target
            read -rp "Tambah masa aktif (hari): " add_days
            [[ -z "$target" || -z "$add_days" ]] && return
            local line proto curr_exp new_exp
            line=$(grep -F "|${target}|" "$EXP_DB" | head -n 1 || true)
            [[ -z "$line" ]] && { warn "Akun tidak ditemukan."; return; }
            proto=$(echo "$line" | cut -d'|' -f1)
            curr_exp=$(echo "$line" | cut -d'|' -f3)
            new_exp=$(date -d "${curr_exp} +${add_days} days" +%Y-%m-%d 2>/dev/null || date -d "+${add_days} days" +%Y-%m-%d)
            if [[ "$proto" == "ssh" ]]; then
                chage -E "$new_exp" "$target" 2>/dev/null || true
            fi
            sed -i "s/^${proto}|${target}|.*/${proto}|${target}|${new_exp}/" "$EXP_DB"
            info "Akun ${target} (${proto^^}) diperpanjang hingga ${new_exp}."
            ;;
        2)
            read -rp "Masukkan Username/Remark yang dihapus: " target
            [[ -z "$target" ]] && return
            local line proto
            line=$(grep -F "|${target}|" "$EXP_DB" | head -n 1 || true)
            [[ -z "$line" ]] && { warn "Akun tidak ditemukan."; return; }
            proto=$(echo "$line" | cut -d'|' -f1)
            if [[ "$proto" == "ssh" ]]; then
                userdel -f "$target" 2>/dev/null || true
            else
                for tag in "${proto}-ws-tls" "${proto}-ws-ntls" "${proto}-grpc"; do
                    jq --arg tag "$tag" --arg email "$target" \
                       '(.inbounds[] | select(.tag == $tag) | .settings.clients) |= map(select(.email != $email))' \
                       "$XRAY_CONF" > "${XRAY_CONF}.tmp" && mv "${XRAY_CONF}.tmp" "$XRAY_CONF"
                done
                systemctl restart xray 2>/dev/null || true
            fi
            grep -vF "|${target}|" "$EXP_DB" > "${EXP_DB}.tmp" && mv "${EXP_DB}.tmp" "$EXP_DB"
            info "Akun ${target} (${proto^^}) berhasil dihapus."
            ;;
    esac
}

check_services() {
    echo -e "\n=== STATUS LAYANAN ==="
    for svc in ssh xray badvpn-udpgw@7100 badvpn-udpgw@7200 badvpn-udpgw@7300; do
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            echo -e "${svc} : ${GREEN}ACTIVE${NC}"
        else
            echo -e "${svc} : ${RED}INACTIVE${NC}"
        fi
    done
}

restart_services() {
    info "Merestart seluruh layanan tunneling..."
    systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true
    systemctl restart xray 2>/dev/null || true
    for port in 7100 7200 7300; do
        systemctl restart "badvpn-udpgw@${port}" 2>/dev/null || true
    done
    info "Semua layanan telah direstart."
}

monitor_vps() {
    install_gotop || true
    if command -v gotop &>/dev/null; then
        clear
        echo -e "${GREEN}Membuka Monitor VPS (gotop)... Tekan 'q' atau 'Ctrl+C' untuk kembali ke menu.${NC}"
        sleep 1.2
        gotop -c green || gotop || true
    else
        echo -e "\n=== MONITOR RESOURCE VPS ==="
        free -h
        echo ""
        df -h /
        echo -e "\nUptime: $(uptime -p)"
    fi
}

setup_telegram_backup() {
    mkdir -p /etc/vpn-backup
    echo -e "${CYAN}=== Setup Backup Telegram (Auto-Hapus >14 Hari) ===${NC}"
    read -rp "Masukkan Bot Token Telegram : " tg_token
    read -rp "Masukkan Chat ID Telegram   : " tg_chat
    if [[ -z "$tg_token" || -z "$tg_chat" ]]; then
        warn "Token atau Chat ID tidak boleh kosong."
        return 1
    fi
    cat > /etc/vpn-backup/telegram.conf << EOF
BOT_TOKEN="${tg_token}"
CHAT_ID="${tg_chat}"
EOF
    chmod 600 /etc/vpn-backup/telegram.conf
    info "Konfigurasi Telegram tersimpan di /etc/vpn-backup/telegram.conf"
}

send_backup_tg() {
    local bkp_file="$1"
    local conf="/etc/vpn-backup/telegram.conf"
    local log_file="/etc/vpn-backup/tg_history.log"
    local max_age=$((14 * 86400))
    local now
    now=$(date +%s)

    if [[ ! -f "$conf" ]]; then
        setup_telegram_backup || return 1
    fi
    source "$conf"
    touch "$log_file"

    local resp msg_id
    resp=$(curl -s -F document=@"$bkp_file" \
        -F caption="📦 Backup $(hostname) | $(cat "$DOMAIN_FILE" 2>/dev/null || echo '-') | $(date '+%Y-%m-%d %H:%M')" \
        "https://api.telegram.org/bot${BOT_TOKEN}/sendDocument?chat_id=${CHAT_ID}")
    msg_id=$(echo "$resp" | jq -r '.result.message_id // empty')

    if [[ -n "$msg_id" ]]; then
        echo "${now}|${msg_id}" >> "$log_file"
        info "Backup terkirim ke Telegram (Msg ID: ${msg_id})."
    else
        warn "Gagal kirim ke Telegram: ${resp}"
    fi

    # Auto-hapus pesan backup Telegram yang umurnya > 14 hari
    local tmp_log="${log_file}.tmp"
    > "$tmp_log"
    while IFS="|" read -r ts old_id; do
        [[ -z "$ts" ]] && continue
        if (( now - ts > max_age )); then
            curl -s "https://api.telegram.org/bot${BOT_TOKEN}/deleteMessage?chat_id=${CHAT_ID}&message_id=${old_id}" >/dev/null
        else
            echo "${ts}|${old_id}" >> "$tmp_log"
        fi
    done < "$log_file"
    mv "$tmp_log" "$log_file"
}

backup_data() {
    local fname="vpn-backup-$(date +%Y%m%d-%H%M%S).tar.gz"
    local bkp_file="/root/${fname}"
    tar -czf "$bkp_file" /etc/xray /etc/ssl/certs/xray.crt /etc/ssl/private/xray.key /root/.acme.sh /etc/vpn-backup 2>/dev/null || true
    info "Backup tersimpan di: ${bkp_file}"

    read -rp "Kirim backup ke Bot Telegram (auto-hapus >14 hari)? [Y/n]: " send_tg
    if [[ "${send_tg,,}" != "n" ]]; then
        send_backup_tg "$bkp_file"
    fi

    read -rp "Buka link HTTP sementara di port 8899? [y/N]: " share
    if [[ "${share,,}" == "y" ]]; then
        local pub_ip
        pub_ip=$(curl -s4 ifconfig.me || hostname -I | awk '{print $1}')
        ufw allow 8899/tcp >/dev/null 2>&1 || true
        echo -e "${GREEN}Link Download : http://${pub_ip}:8899/${fname}${NC}"
        echo -e "${YELLOW}Tekan Ctrl+C setelah selesai restore di VPS baru...${NC}"
        python3 -m http.server 8899 --directory /root || true
        ufw delete allow 8899/tcp >/dev/null 2>&1 || true
        info "Server sementara ditutup & port 8899 dikunci kembali."
    fi
}

restore_data() {
    local files=()
    mapfile -t files < <(ls -1t /root/*.tar.gz 2>/dev/null)
    local src=""

    if [[ ${#files[@]} -gt 0 ]]; then
        echo -e "${CYAN}Daftar file backup di /root/ (terbaru di atas):${NC}"
        local i=1
        for f in "${files[@]}"; do
            local sz
            sz=$(du -h "$f" | awk '{print $1}')
            echo "  ${i}. $(basename "$f") (${sz})"
            ((i++))
        done
        echo "  0. Input manual (URL http://... atau path file lain)"
        echo "  b. Batal / kembali ke menu"
        read -rp "Pilih nomor [0-${#files[@]}/b]: " choice

        if [[ "${choice,,}" == "b" ]]; then
            return 0
        elif [[ "$choice" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= ${#files[@]} )); then
            src="${files[$((choice - 1))]}"
            info "Memilih file: ${src}"
        elif [[ "$choice" == "0" ]]; then
            read -rp "Masukkan URL link backup (http://...) atau path lokal (.tar.gz): " src
        else
            warn "Pilihan tidak valid."
            return 0
        fi
    else
        warn "Tidak ditemukan file .tar.gz di /root/."
        read -rp "Masukkan URL link backup (http://...) atau path lokal (.tar.gz): " src
    fi

    if [[ "$src" =~ ^https?:// ]]; then
        curl -fsSL "$src" | tar -xz -C / || { warn "Gagal mengunduh/ekstrak dari URL."; return 1; }
    elif [[ -f "$src" ]]; then
        tar -xzf "$src" -C /
    else
        warn "Sumber backup tidak valid atau file tidak ditemukan."
        return 1
    fi
    chmod 644 "$CERT_FILE" 2>/dev/null || true
    chmod 600 "$KEY_FILE" "$CF_ENV" /etc/vpn-backup/telegram.conf 2>/dev/null || true
    restart_services
    info "Restore berhasil & layanan sudah di-restart."
}

speedtest_vps() {
    info "Menjalankan pengujian kecepatan jaringan VPS..."
    curl -s https://raw.githubusercontent.com/sivel/speedtest-cli/master/speedtest.py | python3 - --simple || warn "Speedtest gagal."
}

main_install() {
    check_root
    info "Terdeteksi: $(grep PRETTY_NAME /etc/os-release | cut -d'"' -f2)"
    setup_swap_and_sysctl
    install_dependencies
    setup_openssh
    install_badvpn
    install_xray
    install_acme_and_ssl
    setup_cron_jobs
    setup_autostart_menu
    info "Instalasi dasar selesai! Silakan pilih menu 10 (Set / Ganti Domain) untuk memasang SSL TLS."
}

menu() {
    check_root
    while true; do
        clear
        local active_dom="Belum diset"
        [[ -f "$DOMAIN_FILE" ]] && active_dom=$(cat "$DOMAIN_FILE")
        echo -e "${CYAN}==================================================${NC}"
        echo -e "           VPN AUTO INSTALLER - MENU CLI          "
        echo -e " Domain Aktif : ${GREEN}${active_dom}${NC}"
        echo -e " Transport    : WS TLS (443) | WS HTTP (80) | gRPC"
        echo -e "${CYAN}==================================================${NC}"
        echo " 1. Install Base (Wajib pertama kali)"
        echo " 2. Cek Status Layanan"
        echo " 3. Restart Semua Layanan"
        echo " 4. Buat Akun SSH & SSH-WS (TLS/HTTP)"
        echo " 5. Buat Akun VLESS (WS TLS, WS HTTP, gRPC)"
        echo " 6. Buat Akun VMess (WS TLS, WS HTTP, gRPC)"
        echo " 7. Buat Akun Trojan (WS TLS, WS HTTP, gRPC)"
        echo " 8. Daftar / Perpanjang / Hapus Akun Aktif"
        echo " 9. Monitor Resource VPS Real-Time (CPU/RAM/Net)"
        echo "10. Set / Ganti Domain (Terbitkan SSL)"
        echo "11. Backup Konfigurasi & Akun"
        echo "12. Restore Backup"
        echo "13. Speedtest VPS"
        echo " 0. Keluar"
        echo -e "${CYAN}==================================================${NC}"
        read -rp "Pilih menu [0-13]: " opt
        case "$opt" in
            1) main_install ;;
            2) check_services ;;
            3) restart_services ;;
            4) create_ssh_user ;;
            5) add_xray_client "vless" ;;
            6) add_xray_client "vmess" ;;
            7) add_xray_client "trojan" ;;
            8) list_and_manage_accounts ;;
            9) monitor_vps ;;
            10) change_domain ;;
            11) backup_data ;;
            12) restore_data ;;
            13) speedtest_vps ;;
            0) exit 0 ;;
            *) warn "Pilihan tidak valid." ;;
        esac
        echo ""
        read -rp "Tekan Enter..." _
    done
}

if [[ "${1:-}" == "--install" ]]; then
    main_install
else
    menu
fi
