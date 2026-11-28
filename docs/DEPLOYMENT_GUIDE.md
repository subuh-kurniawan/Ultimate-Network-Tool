# 🚀 Multiplatform Deployment Guide / Panduan Penerapan Lintas Platform

[Bahasa Indonesia](#bahasa-indonesia) | [English](#english)

---

<a name="bahasa-indonesia"></a>
## 🇮🇩 Bahasa Indonesia

UltiNetMon Pro dilengkapi peluncur latar belakang (*headless*) yang disesuaikan secara khusus untuk setiap sistem operasi utama.

### Kebutuhan Sistem
* Python versi 3.7 atau lebih baru sudah terpasang.
* Tidak memerlukan instalasi paket tambahan (`pip install`).

---

### 🍎 Penerapan di macOS

#### Opsi 1: Menubar Native & Aplikasi Headless (Direkomendasikan)
1. Klik dua kali `UltiNetMon.app` atau buka melalui Spotlight.
2. Layanan latar belakang akan berjalan di `http://localhost:7788`.
3. Ikon status native Cocoa (`🛡️ UltiNetMon`) akan muncul di bilah menu atas macOS.
4. Klik ikon menubar untuk melihat status aktif, membuka dashboard di browser, atau mematikan layanan.
5. Untuk mematikan seluruh proses, klik dua kali `Stop UltiNetMon.app` atau pilih opsi **Quit** pada menubar.

#### Opsi 2: Baris Perintah Terminal
```bash
# Menjalankan di latar belakang
./ultinetmon_service.sh start

# Memeriksa status proses
./ultinetmon_service.sh status

# Menghentikan layanan
./ultinetmon_service.sh stop
```

---

### 🪟 Penerapan di Windows (10 / 11 / Server)

#### Opsi 1: Peluncur Headless VBScript (Tanpa Jendela Hitam CMD)
1. Klik dua kali file `Launch_UltiNetMon_Headless.vbs`.
2. Script menjalankan `bootstrap.py` secara tersembunyi tanpa memunculkan jendela terminal hitam dan otomatis membuka browser default ke `http://localhost:7788`.
3. Untuk menghentikan layanan, klik dua kali `Stop_UltiNetMon_Headless.vbs`.

#### Opsi 2: Script Batch Windows
* `ultinetmon_launcher.bat`: Menjalankan server dengan konsol log aktif.
* `Stop_UltiNetMon.bat`: Menghentikan proses background Python.

---

### 🐧 Penerapan di Linux & Raspberry Pi

#### Opsi 1: Layanan Otomatis Systemd (Mulai Otomatis Saat Booting)
```bash
# Daftarkan dan aktifkan service systemd
chmod +x install_linux_service.sh
sudo ./install_linux_service.sh

# Manajemen layanan
sudo systemctl status ultinetmon
sudo systemctl restart ultinetmon
sudo systemctl stop ultinetmon
```

#### Opsi 2: Menu Aplikasi Desktop (GNOME, KDE, XFCE)
* Salin `UltiNetMon.desktop` ke folder aplikasi pengguna:
```bash
cp UltiNetMon.desktop ~/.local/share/applications/
chmod +x ~/.local/share/applications/UltiNetMon.desktop
```

---

<a name="english"></a>
## 🇬🇧 English

UltiNetMon Pro includes headless, background-first launchers tailored for every major operating system.

### Prerequisites
* Python 3.7 or newer installed and available in the system PATH.
* Zero third-party `pip` modules required.

---

### 🍎 macOS Deployment

#### Option 1: Native Menubar & Headless App Bundle (Recommended)
1. Double-click `UltiNetMon.app` or launch it via Spotlight / Alfred.
2. The headless background service starts on `http://localhost:7788`.
3. A native Cocoa menubar status item (`🛡️ UltiNetMon`) appears on the top macOS menu bar.
4. Click the menubar item to view live status, open the dashboard in your default browser, or stop the service.
5. To gracefully stop all processes, double-click `Stop UltiNetMon.app` or choose **Quit** from the menubar item.

#### Option 2: Command Line (CLI)
```bash
# Start in background
./ultinetmon_service.sh start

# Check running status
./ultinetmon_service.sh status

# Stop background service
./ultinetmon_service.sh stop
```

---

### 🪟 Windows Deployment (10 / 11 / Server)

#### Option 1: Headless VBScript Launchers (Zero Black Terminal Windows)
1. Double-click `Launch_UltiNetMon_Headless.vbs`.
2. The script runs `bootstrap.py` in completely hidden background mode (`WScript.Shell.Run ..., 0, False`) and automatically launches your default web browser to `http://localhost:7788`.
3. To stop the daemon, double-click `Stop_UltiNetMon_Headless.vbs`.

#### Option 2: Windows Batch Scripts
* `ultinetmon_launcher.bat`: Starts the server with a visible diagnostic console.
* `Stop_UltiNetMon.bat`: Gracefully terminates background Python server processes.

---

### 🐧 Linux & Raspberry Pi Deployment

#### Option 1: Systemd Background Service (Auto-Start on Boot)
```bash
# Install and register systemd daemon
chmod +x install_linux_service.sh
sudo ./install_linux_service.sh

# Control the system service
sudo systemctl status ultinetmon
sudo systemctl restart ultinetmon
sudo systemctl stop ultinetmon
```

#### Option 2: Desktop Shortcut (GNOME, KDE, XFCE)
* Copy `UltiNetMon.desktop` to `~/.local/share/applications/` or to your Desktop:
```bash
cp UltiNetMon.desktop ~/.local/share/applications/
chmod +x ~/.local/share/applications/UltiNetMon.desktop
```

---
