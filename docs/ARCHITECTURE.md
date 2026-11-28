# 🏛️ Technical Architecture / Arsitektur Teknis

[Bahasa Indonesia](#bahasa-indonesia) | [English](#english)

---

<a name="bahasa-indonesia"></a>
## 🇮🇩 Bahasa Indonesia

UltiNetMon Pro dirancang sebagai rangkaian intelijen Network Operations Center (NOC) dan Security Operations Center (SOC) kelas enterprise yang ringan. Beroperasi dengan **zero external dependencies**, sepenuhnya berjalan di atas pustaka standar Python 3.

### 1. Filosofi Zero-Dependency
* **Tanpa `pip install`**: Seluruh modul dibangun menggunakan modul bawaan Python 3: `socket`, `struct`, `urllib`, `ssl`, `json`, `concurrent.futures`, `http.server`, `subprocess`, `os`, `sys`, `time`, `re`.
* **Portabilitas Lintas Platform**: Berjalan seragam di macOS (Darwin), Linux (Debian, Ubuntu, Arch, Alpine, Raspberry Pi OS), dan Windows (Windows 10, 11, Server).

### 2. Jalur Penemuan & Pemindaian Jaringan Multithread
* **Ping Sweep Cepat**: Menggunakan `ThreadPoolExecutor(max_workers=64)` untuk mengirimkan paket probe ke seluruh subnet `/24` dalam waktu kurang dari 3 detik.
* **Ekstraksi Tabel Kernel ARP**: Mengurai tabel tetangga kernel sistem operasi (`/proc/net/arp` di Linux, `arp -an` di macOS, `arp -a` di Windows) untuk memetakan alamat MAC dan IP secara instan.
* **Evidence Confidence Engine**: Menghitung probabilitas kepastian identitas perangkat (skor 0–100%) melalui formula pembobotan multi-indikator.

### 3. Inspeksi Paket Mendalam & Diseksi Pasif TLS SNI
* **Integrasi Raw Socket & BPF**: Menangkap frame jaringan L2/L3 menggunakan socket mentah (`AF_PACKET` pada Linux) atau sniffer native sistem.
* **Diseksi TLS Client Hello**:
  * Mendeteksi handshake TLS Type `0x16` dan Handshake Message `0x01` (Client Hello).
  * Membaca daftar ekstensi TLS untuk menemukan Extension Type `0x0000` (Server Name Indication).
  * Mengekstrak nama domain tujuan (seperti server cloud IoT Tuya, Apple iCloud, Google, AWS) secara pasif tanpa memerlukan instalasi sertifikat root/MITM.

### 4. AI Co-Pilot Deterministik Offline
* Berjalan 100% lokal tanpa API key dan tanpa membocorkan data topologi ke cloud pihak ketiga.
* Memproses pohon keputusan heuristik untuk menganalisis anomali latensi, kerentanan IoT, ancaman ARP poisoning, serta memproduksi skrip mitigasi karantina firewall dalam hitungan milidetik.

---

<a name="english"></a>
## 🇬🇧 English

UltiNetMon Pro is engineered as an enterprise-grade, lightweight Network Operations Center (NOC) and Security Operations Center (SOC) intelligence suite. It functions with **zero third-party dependencies**, running entirely on the Python 3 standard library.

```
                      +------------------------------------------+
                      |         Web Dashboard & Native UI        |
                      |   (vis.js Canvas, Cocoa Menubar, CSS3)   |
                      +--------------------+---------------------+
                                           | HTTP / REST API (Port 7788)
                      +--------------------+---------------------+
                      |           netscan.py Core Server         |
                      |        (BaseHTTPRequestHandler)          |
                      +----+-------------------------------+-----+
                           |                               |
       +-------------------+---------------+   +-----------+-------------------+
       |    Reconnaissance & Discovery     |   |    Deep Security & Telemetry  |
       |  - ARP Cache Reader (Proc/Sys)    |   |  - Passive TLS SNI Dissector  |
       |  - Multi-threaded Ping Sweep      |   |  - Mini-Shodan Vulnerability  |
       |  - IEEE OUI Vendor Mapper         |   |  - Wireshark-Grade Sniffer    |
       |  - TTL-based OS Fingerprinter     |   |  - DNS Integrity (DoH RFC8484)|
       +-------------------+---------------+   +-----------+-------------------+
                           |                               |
                           +---------------+---------------+
                                           |
                      +--------------------+---------------------+
                      |    Deterministic Offline AI Co-Pilot     |
                      |  - Latency & Jitter Triage Heuristics    |
                      |  - Dynamic Threat Containment Generator  |
                      |  - Bufferbloat & QoS Analyzer            |
                      +--------------------+---------------------+
                                           |
                      +--------------------+---------------------+
                      |       Persistent Storage Engine          |
                      |     (.ultinetmon_data/*.json, *.pcap)    |
                      +------------------------------------------+
```

### 1. Zero-Dependency Engine
* **No `pip install` required**: Uses only standard library modules: `socket`, `struct`, `urllib`, `ssl`, `json`, `concurrent.futures`, `http.server`, `subprocess`, `os`, `sys`, `time`, `re`.
* **Cross-Platform Portability**: Executes identically across macOS (Darwin), Linux (Debian, Ubuntu, Arch, Alpine, Raspberry Pi OS), and Windows (Windows 10, 11, Server).

### 2. Multi-threaded Discovery & Scanner Pipeline
* **High-Speed Ping Sweep**: Utilizes `concurrent.futures.ThreadPoolExecutor(max_workers=64)` to dispatch fast ICMP echo or UDP probing packets across the local subnet `/24` in under 3 seconds.
* **ARP Table Ingestion**: Reads OS kernel neighbor tables (`/proc/net/arp` on Linux, `arp -an` on macOS, `arp -a` on Windows) to extract MAC-to-IP relationships.
* **Evidence Confidence Engine**: Calculates device certainty (0–100%) through weighted heuristics:
  $$\text{Score} = w_{\text{OUI}} + w_{\text{mDNS}} + w_{\text{Ports}} + w_{\text{TTL}} + w_{\text{HTTP}}$$

### 3. Deep Packet Inspection & Passive TLS SNI Engine
* **Raw Socket & BPF Integration**: Captures L2/L3 frames using raw sockets (`AF_PACKET` on Linux) or system-level sniffers.
* **TLS Client Hello Dissector**:
  * Scans for TLS Handshake Type `0x16` and Handshake Message `0x01` (Client Hello).
  * Traverses TLS Cipher Suites and Extensions to locate Extension Type `0x0000` (Server Name Indication).
  * Extracts fully qualified domain names (e.g., `*.tuyaeu.com`, `gateway.icloud.com`, `mqtt.googleapis.com`) without decrypting payloads or installing MITM certificates.

### 4. Deterministic Offline AI Co-Pilot
* Runs locally with **zero external cloud calls** to prevent network configuration and IP address leaks.
* Evaluates multi-dimensional state trees (latency distributions, open port combinations, rogue MAC appearances, packet error ratios) to output targeted executive triage reports and remediation scripts.

---
