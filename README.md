# VPN Auto Installer Script

Script auto-installer layanan tunneling yang ringan dan dioptimalkan khusus untuk VPS berkapasitas **1 GB RAM / 1 CPU** (dilengkapi auto-swap 2GB & TCP BBR).

## ✨ Fitur Aktif
- **SSH Plain & SSH WebSocket** (TLS port 443 & HTTP port 80, path `/ssh`)
- **SSH UDP / BadVPN UDPGW** (Multi-port `7100`, `7200`, `7300` dengan auto-restart)
- **VLESS, VMESS, & TROJAN WS TLS** (All-in-one via Xray-core, path `/vless`, `/vmess`, `/trojan`)
- **Auto SSL Let's Encrypt** (`acme.sh` standalone terintegrasi langsung ke Xray)
- **CLI Menu Interaktif** (Otomatis muncul saat login SSH & dapat dipanggil lewat perintah `menu`)
- **Cek & Restart Service**, **Monitor RAM/Swap/Disk**, **Speedtest**, **Backup & Restore**, serta **Auto-Reboot harian** (04:00)

## 🖥️ OS Support
- Debian 10+
- Ubuntu 20.04+ (Teruji di Ubuntu 24.04 LTS)

## 🔧 Cara Install

Jalankan perintah berikut sebagai `root` pada VPS bersih:

```bash
wget -O /usr/local/bin/vpn-menu [https://raw.githubusercontent.com/heri23y06/vpn-auto-installer/main/install.sh](https://raw.githubusercontent.com/heri23y06/vpn-auto-installer/main/install.sh) && chmod +x /usr/local/bin/vpn-menu && vpn-menu
