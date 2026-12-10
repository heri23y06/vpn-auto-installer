#!/usr/bin/env bash
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

info()  { echo -e "${GREEN}[INFO]${NC} $1"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }

if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[ERROR]${NC} Skrip ini wajib dijalankan sebagai root!"
    exit 1
fi

echo -e "${YELLOW}==================================================${NC}"
echo -e "${YELLOW}      UNINSTALL VPN AUTO INSTALLER (CLEAN)        ${NC}"
echo -e "${YELLOW}==================================================${NC}"
read -rp "Yakin ingin menghapus seluruh layanan VPN & akun? [y/N]: " confirm
[[ "${confirm,,}" != "y" ]] && { echo "Uninstall dibatalkan."; exit 0; }

# 1. Hapus user SSH yang dibuat melalui script (dari /etc/xray/accounts.db)
if [[ -f /etc/xray/accounts.db ]]; then
    info "Menghapus user SSH yang terdaftar di accounts.db..."
    while IFS='|' read -r proto user exp_date; do
        if [[ "$proto" == "ssh" ]] && [[ -n "$user" ]]; then
            userdel -f "$user" 2>/dev/null || true
        fi
    done < /etc/xray/accounts.db
fi

# 2. Hentikan dan hapus systemd service Xray & BadVPN (7100, 7200, 7300)
info "Menghentikan dan menghapus service Xray & BadVPN..."
systemctl stop xray 2>/dev/null || true
systemctl disable xray 2>/dev/null || true
rm -f /etc/systemd/system/xray.service
rm -rf /etc/systemd/system/xray.service.d

for port in 7100 7200 7300; do
    systemctl stop "badvpn-udpgw@${port}.service" 2>/dev/null || true
    systemctl disable "badvpn-udpgw@${port}.service" 2>/dev/null || true
done
rm -f /etc/systemd/system/badvpn-udpgw@.service
systemctl daemon-reload

# 3. Hapus binary, database, log, sertifikat SSL, dan gotop
info "Menghapus binary, konfigurasi Xray, SSL, dan menu..."
rm -f /usr/local/bin/xray
rm -f /usr/local/bin/badvpn-udpgw
rm -f /usr/local/bin/vpn-menu
rm -f /usr/local/bin/menu
rm -f /usr/local/bin/vpn-cleaner
rm -f /usr/local/bin/gotop
rm -rf /usr/local/share/xray
rm -rf /etc/xray
rm -rf /var/log/xray
rm -f /etc/ssl/certs/xray.crt
rm -f /etc/ssl/private/xray.key
rm -rf /root/.acme.sh
rm -rf /root/.config/gotop

# 4. Hapus cronjob maintenance & blok auto-start di /root/.bashrc
info "Membersihkan cronjob dan auto-start menu di .bashrc..."
rm -f /etc/cron.d/vpn-maintenance
systemctl restart cron 2>/dev/null || service cron restart 2>/dev/null || true

if [[ -f /root/.bashrc ]]; then
    sed -i '/# Auto-start VPN Menu pada sesi SSH interaktif/,+3d' /root/.bashrc
    sed -i '/vpn-menu/d' /root/.bashrc
fi

# 5. Hapus kernel sysctl tuning
info "Mengembalikan pengaturan kernel sysctl..."
rm -f /etc/sysctl.d/99-vpn-tuning.conf
sysctl --system >/dev/null 2>&1 || true

# 6. Opsional: Hapus Swapfile 2GB jika dibuat oleh script
if [[ -f /swapfile ]]; then
    read -rp "Hapus juga /swapfile 2GB yang dibuat installer? [y/N]: " rm_swap
    if [[ "${rm_swap,,}" == "y" ]]; then
        swapoff /swapfile 2>/dev/null || true
        rm -f /swapfile
        sed -i '/\/swapfile/d' /etc/fstab
        info "Swapfile dihapus."
    fi
fi

# 7. Pastikan OpenSSH tetap berjalan normal di Port 22
info "Memverifikasi koneksi OpenSSH tetap aktif..."
if [[ -f /etc/ssh/sshd_config.bak ]]; then
    read -rp "Kembalikan /etc/ssh/sshd_config ke backup awal (.bak)? [y/N]: " restore_ssh
    if [[ "${restore_ssh,,}" == "y" ]]; then
        mv -f /etc/ssh/sshd_config.bak /etc/ssh/sshd_config
    fi
fi
systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || true

# Hapus file uninstall.sh sendiri jika ada di direktori saat ini
rm -f "$0" 2>/dev/null || true

echo -e "${GREEN}==================================================${NC}"
echo -e "${GREEN}   UNINSTALL SELESAI! VPS BERSIH & SSH AMAN.      ${NC}"
echo -e "${GREEN}==================================================${NC}"
