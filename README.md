# VPN Auto Installer Script

Script auto-installer layanan tunneling serba-guna yang ringan dan dioptimalkan khusus untuk VPS berkapasitas **1 GB RAM / 1 CPU** (dilengkapi auto-swap 2GB & TCP BBR).

## ✨ Fitur Aktif
- **SSH Plain & SSH WebSocket** (TLS port 443 & Non-TLS port 80, path `/ssh`)
- **SSH UDP / BadVPN UDPGW** (Multi-port `7100`, `7200`, `7300` dengan auto-restart)
- **VLESS, VMESS, & TROJAN Multi-Transport** (All-in-one dalam 1 proses Xray-core):
  - **WebSocket TLS** (Port `443`, path `/vless`, `/vmess`, `/trojan`)
  - **WebSocket Non-TLS / HTTP** (Port `80`, path `/vless`, `/vmess`, `/trojan`)
  - **gRPC TLS** (Port `443`, serviceName `vless-grpc`, `vmess-grpc`, `trojan-grpc`)
- **Manajemen Akun Lengkap** (Lihat daftar akun aktif, Perpanjang/Renew, Hapus manual, & Auto-hapus akun expired harian)
- **Auto SSL Let's Encrypt** (`acme.sh` standalone terintegrasi langsung ke Xray)
- **CLI Menu Interaktif** (Otomatis muncul saat login SSH & dapat dipanggil kapan saja lewat perintah `menu`)

## 🖥️ OS Support
- Debian 10+
- Ubuntu 20.04+ (Teruji di Ubuntu 24.04 LTS)

## 🗑️ Cara Uninstall

Jalankan perintah berikut sebagai `root` untuk menghapus seluruh layanan dan konfigurasi dengan aman:

```bash
bash <(curl -fsSL [https://raw.githubusercontent.com/heri23y06/vpn-auto-installer/main/Uninstall.sh](https://raw.githubusercontent.com/heri23y06/vpn-auto-installer/main/Uninstall.sh))
```

## 🚀 Cara Install

Jalankan perintah berikut sebagai `root` pada VPS bersih:

```bash
wget -O /usr/local/bin/vpn-menu [https://raw.githubusercontent.com/heri23y06/vpn-auto-installer/main/install.sh](https://raw.githubusercontent.com/heri23y06/vpn-auto-installer/main/install.sh) && chmod +x /usr/local/bin/vpn-menu && bash /usr/local/bin/vpn-menu --install
```
