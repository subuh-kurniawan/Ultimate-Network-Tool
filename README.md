# 🛡️ UltiNetMon Pro (Ultimate Network Tool)
### Enterprise Network Cartography, Cyber Threat Hunter, Wireshark-Grade Sniffer, Cloud Telemetry & Offline AI Co-Pilot

[![Python Version](https://img.shields.io/badge/python-3.7+-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Dependencies](https://img.shields.io/badge/dependencies-0%20external%20(Pure%20Stdlib)-brightgreen.svg)]()
[![Platform](https://img.shields.io/badge/platform-macOS%20|%20Windows%20|%20Linux%20|%20Raspberry%20Pi-lightgrey.svg)]()

> 🌐 **Live Documentation Portal / Portal Dokumentasi Web**: [https://subuh-kurniawan.github.io/Ultimate-Network-Tool/](https://subuh-kurniawan.github.io/Ultimate-Network-Tool/)

[English](#english) | [Bahasa Indonesia](#bahasa-indonesia)

---

<a name="english"></a>
## 🇬🇧 English

![UltiNetMon Pro Dashboard](docs/screenshots/dashboard_overview.png)

**UltiNetMon Pro** is a multiplatform Network Operations Center (NOC) and Security Operations Center (SOC) intelligence suite engineered in **100% native Python 3 with zero external dependencies**. It combines topology cartography, deep packet inspection, threat hunting, and local AI reasoning into a self-healing application.

### 🌟 Key Capabilities at a Glance

| Feature Category | Description | Screenshot |
| :--- | :--- | :--- |
| **Vector Topology Cartography** | Interactive dynamic physics canvas with **Time-Travel Drift Differ** highlighting `NEW`, `OFFLINE`, and `DRIFT` nodes. | ![Topology](docs/screenshots/topology_cartography.png) |
| **Cyber Threat Hunter & Defense Shield** | ARP Poisoning auditor, DNS Integrity cross-checker (DoH), Rogue DHCP detector, and 1-click **Host Quarantine Generator** (`pfctl` / `iptables`). | ![Threat Hunter](docs/screenshots/threat_hunter_shield.png) |
| **Wireshark-Grade Packet Sniffer** | Native L2/L3 frame sniffer with dual-pane canonical Hex + ASCII dump, protocol tree dissection, and standard binary `.pcap` export. | ![Packet Sniffer](docs/screenshots/packet_sniffer_wireshark.png) |
| **Passive TLS SNI & Cloud Telemetry** | Intercepts TLS Client Hello handshakes to map local devices to external clouds (Tuya, Apple, Google, AWS, Cloudflare, Azure). | ![Cloud Telemetry](docs/screenshots/cloud_telemetry.png) |
| **Offline AI Network Co-Pilot** | Deterministic local reasoning engine providing 1-click diagnostic triage (Latency, Jitter, Zero-Trust quarantine) without cloud calls. | ![AI Co-Pilot](docs/screenshots/ai_copilot.png) |
| **Network Doctor & QoS Benchmark** | 4-pillar automated health check (Address conflicts, group dropouts, link flapping, latency) and full-duplex Bufferbloat tester. | ![Network Doctor](docs/screenshots/network_doctor.png) |

---

### 🚀 Quick Start (Zero Installation Required)

No `pip install` commands are needed. Clone and launch immediately:

#### 🍎 macOS
* **Native Menubar & App**: Double-click `UltiNetMon.app`. A native status item (`🛡️ UltiNetMon`) appears on the menu bar and opens `http://localhost:7788`.
* **To Stop**: Double-click `Stop UltiNetMon.app` or choose **Quit** from the menubar item.

#### 🪟 Windows (10 / 11 / Server)
* **Headless Background Launch**: Double-click `Launch_UltiNetMon_Headless.vbs` (runs quietly in background without terminal windows).
* **To Stop**: Double-click `Stop_UltiNetMon_Headless.vbs`.

#### 🐧 Linux & Raspberry Pi
* **Systemd Service**: Run `sudo ./install_linux_service.sh` for boot persistence.
* **CLI Background**: `./ultinetmon_service.sh start` (and `./ultinetmon_service.sh stop`).

---

### 📚 In-Depth Documentation

* 🏛️ [System Architecture](docs/ARCHITECTURE.md) - Internal design, zero-dependency engine, and thread pipeline.
* 🌟 [Feature Deep Dive](docs/FEATURES.md) - Detailed breakdown of all 10 core subsystems.
* 🚀 [Multiplatform Deployment Guide](docs/DEPLOYMENT_GUIDE.md) - macOS menubar, Windows VBScript, and Linux systemd instructions.
* 🔌 [REST API Reference](docs/API_REFERENCE.md) - Endpoints and payloads for automation.
* 🛡️ [Cyber Threat Hunting Guide](docs/CYBER_DEFENSE.md) - ARP defense, DNS-over-HTTPS verification, and quarantine scripts.
* 📜 [Credits & Upstream Attributions](docs/CREDITS.md) - Detailed credits for all adopted research and projects.

---

<a name="bahasa-indonesia"></a>
## 🇮🇩 Bahasa Indonesia

![UltiNetMon Pro Dashboard](docs/screenshots/dashboard_overview.png)

**UltiNetMon Pro** adalah aplikasi intelijen Network Operations Center (NOC) dan Security Operations Center (SOC) lintas platform yang dibangun menggunakan **100% pustaka standar Python 3 tanpa ketergantungan paket luar (zero external dependencies)**. Aplikasi ini memadukan kartografi topologi jaringan interaktif, inspeksi paket mendalam, deteksi ancaman siber, dan penalaran AI lokal dalam satu sistem yang tangguh.

### 🌟 Ringkasan Fitur Unggulan

* 🌐 **Kartografi Topologi Vektor**: Kanvas fisika vis.js interaktif dengan visualisasi **Time-Travel Drift Differ** yang menandai perangkat `NEW` (hijau), `OFFLINE` (merah putus-putus), dan `DRIFT` (kuning pergeseran IP/MAC).
* 🛡️ **Cyber Threat Hunter & Perisai Pertahanan Aktif**: Mendeteksi serangan ARP Poisoning (MITM), audit integritas DNS terhadap DNS terenkripsi (DoH RFC 8484 Cloudflare/Google), deteksi Rogue DHCP, serta generator **Karantina Host** (`pfctl` macOS / `iptables` Linux).
* 🦈 **Sniffer Paket Sekelas Wireshark**: Menangkap paket data langsung dari kernel dengan tampilan ganda Hex + ASCII kanonikal, pembedahan pohon protokol, dan ekspor biner `.pcap` standar Wireshark.
* ☁️ **Diseksi Pasif TLS SNI & Telemetri Cloud**: Memetakan tujuan cloud perangkat IoT lokal (Tuya, Apple iCloud, Google Cloud, AWS, Cloudflare, Xiaomi) melalui analisis pasif TLS Client Hello tanpa sertifikat MITM.
* 🤖 **AI Co-Pilot Jaringan Offline**: Asisten diagnostik lokal tanpa API key dan tanpa membocorkan data jaringan ke internet, dilengkapi skenario 1-klik untuk diagnosis latensi/jitter dan isolasi keamanan Zero-Trust.
* 🩺 **Network Doctor & Bufferbloat QoS**: 4 pilar pengujian kesehatan otomatis (konflik IP, pemadaman serentak, link flapping, lonjakan latensi) serta pengukur bufferbloat berperingkat A+ hingga F.

---

### 🚀 Panduan Memulai Cepat (Tanpa Instalasi Tambahan)

Tidak membutuhkan perintah `pip install`. Langsung jalankan:

#### 🍎 macOS
* **Aplikasi & Menubar**: Klik dua kali `UltiNetMon.app`. Ikon status native (`🛡️ UltiNetMon`) akan muncul di menu bar atas dan otomatis membuka browser ke `http://localhost:7788`.
* **Mematikan**: Klik dua kali `Stop UltiNetMon.app` atau pilih **Quit** pada menu bar.

#### 🪟 Windows (10 / 11 / Server)
* **Peluncur Headless**: Klik dua kali `Launch_UltiNetMon_Headless.vbs` (berjalan di latar belakang tanpa jendela hitam CMD).
* **Mematikan**: Klik dua kali `Stop_UltiNetMon_Headless.vbs`.

#### 🐧 Linux & Raspberry Pi
* **Layanan Systemd**: Jalankan `sudo ./install_linux_service.sh` agar aktif otomatis saat booting.
* **CLI Latar Belakang**: `./ultinetmon_service.sh start` (dan `./ultinetmon_service.sh stop`).

---

### 📜 Kredit & Penghargaan Terbuka (Credits & Attributions)

UltiNetMon Pro menghargai dan mengadopsi karya, metodologi, dan inovasi dari proyek-proyek open-source terkemuka:
1. **[Sived80/vedetta](https://github.com/Sived80/vedetta)**: Tata letak UI responsif 2-kolom, Living Cycle Donut Gauge, Transparent Evidence Scoring model, Network Doctor (4 pilar), Wake-on-LAN, dan dataset vendor OUI offline.
2. **[291-Group/LAN-Orangutan](https://github.com/291-Group/LAN-Orangutan)**: Model inventaris perangkat persisten, mesin perbandingan diferensial snapshot jaringan (Time-Travel diff), dan pelabelan kustom.
3. **[HaxL0p4/L0p4Map](https://github.com/HaxL0p4/L0p4Map)**: Pemetaan topologi hierarkis multi-tingkat, heuristik inferensi peran jaringan, dan fingerprinting OS pasif berbasis nilai TTL IP.
4. **[Y0oshi/Project-Deep-Focus](https://github.com/Y0oshi/Project-Deep-Focus)**: Probe audit kerentanan IoT Mini-Shodan (FTP Anonymous, VNC No-Auth RFB, RTSP CCTV unauthenticated stream, MQTT open broker, SSH KEX).
5. **[Wireshark & Libpcap Project](https://www.wireshark.org/)**: Spesifikasi header global format capture PCAP (`0xa1b2c3d4`) dan konvensi inspeksi dual-pane Hex + ASCII.
6. **[NIST SP 800-61 Rev. 2](https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final)**: Kerangka kerja penanganan insiden dan desain aturan isolasi/karantina kernel firewall.
7. **[Cloudflare & Google Public DNS (DoH)](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/)**: Endpoint kueri DNS terenkripsi RFC 8484 untuk verifikasi anti-spoofing DNS lokal.

Untuk detail atribusi lengkap, silakan lihat [docs/CREDITS.md](docs/CREDITS.md).

---

### 📄 Lisensi
Didistribusikan di bawah lisensi terbuka [MIT License](LICENSE).
