# 🌟 Comprehensive Feature Breakdown / Panduan Fitur Lengkap

[Bahasa Indonesia](#bahasa-indonesia) | [English](#english)

---

<a name="bahasa-indonesia"></a>
## 🇮🇩 Bahasa Indonesia

UltiNetMon Pro menggabungkan 10 kapabilitas SOC/NOC kelas enterprise ke dalam satu aplikasi ringan.

### 1. Kartografi Topologi Vektor dengan Time-Travel Drift Differ
* **Kanvas Fisika Interaktif**: Graf vektor real-time menggunakan vis.js dengan simulasi gravitasi antar node.
* **Pembagian Tingkat Hierarki**:
  * **Tingkat 0**: WAN / Uplink Internet Publik.
  * **Tingkat 1**: Router Gateway Utama (`192.168.0.1`).
  * **Tingkat 2**: Access Point, Repeater WiFi, dan Switch Jaringan.
  * **Tingkat 3**: Komputer, Laptop, Ponsel, dan Perangkat IoT.
* **Time-Travel Drift Differ**: Membandingkan status jaringan saat ini dengan snapshot sebelumnya:
  * 🟢 **NEW**: Perangkat baru yang baru bergabung.
  * 🔴 **OFFLINE**: Perangkat yang terputus dari jaringan.
  * 🟡 **DRIFT**: Perangkat yang mengalami perubahan IP atau atribut MAC.

---

### 2. Kategori Tiles & Donut Gauge Siklus Pemindaian
* **Cincin Siklus Real-Time**: Gauge SVG donat yang memantau hitung mundur dan status pemindai latar belakang.
* **Grup Filter Kategori**: Memilah perangkat berdasarkan peran fungsionalnya (Gateway, Apple, PC, Mobile, IoT).
* **Sparkbar Histori 24 Jam**: Grafik mini keaktifan perangkat selama 24 jam terakhir.

---

### 3. Cyber Threat Hunter & Perisai Pertahanan Aktif
* **Audit Keracunan ARP (ARP Poisoning)**: Mendeteksi serangan Man-in-the-Middle (MITM) saat ada alamat MAC duplikat yang mengklaim beberapa IP berbeda.
* **Verifikasi Integritas DNS**: Mengaudit resolusi DNS lokal terhadap DNS terenkripsi (DoH) Cloudflare (`1.1.1.1`) dan Google (`8.8.8.8`) untuk mengungkap pembajakan DNS.
* **Deteksi Rogue DHCP**: Mendeteksi server DHCP liar/palsu yang membagikan rute gateway salah.
* **Perisai Pertahanan Aktif**: Menghasilkan perintah binding ARP statis (`arp -s`) untuk mengunci tabel ARP kernel.
* **Generator Karantina Host**: Menghasilkan aturan firewall kernel (`pfctl` di macOS, `iptables` di Linux) untuk mengisolasi perangkat mencurigakan seketika.

---

### 4. Sniffer Paket Sekelas Wireshark & Ekspor PCAP
* **Sniffer Native L2/L3**: Menangkap paket data langsung tanpa memerlukan library pihak ketiga.
* **Dual-Pane Hex Dump**: Tampilan 16-byte kanonikal heksadesimal berdampingan dengan karakter teks ASCII.
* **Diseksi Pohon Protokol**: Membedah header Ethernet II, IPv4, ARP, ICMP, TCP, dan UDP.
* **Ekspor Biner PCAP**: Menghasilkan file `.pcap` biner yang dapat langsung dibuka di Wireshark.

---

### 5. Diseksi Pasif TLS SNI & Telemetri Cloud
* **Pemetaan Cloud Tanpa Interupsi**: Membaca Server Name Indication (SNI) dari paket TLS Client Hello.
* **Identifikasi Platform Cloud**: Memetakan koneksi perangkat IoT ke server cloud utama (Tuya, Apple, Google, AWS, Cloudflare, Xiaomi, Azure).

---

### 6. AI Co-Pilot Jaringan Offline
* **Zero Cloud Leakage**: Berjalan 100% lokal tanpa API key dan tanpa membocorkan data jaringan ke internet.
* **Skenario Triage 1-Klik**:
  * 🩺 Diagnosis Latensi & Jitter
  * 🛡️ Eksekusi Karantina Host Terisolasi
  * ⚡ Optimasi Bufferbloat & Manajemen Antrean QoS
  * 🚨 Penyelidikan Perangkat Asing (Rogue Device)
* **Konsol Diagnostik Interaktif**: Mesin tanya-jawab berbasis penalaran aturan lokal.

---

### 7. Vedetta Network Doctor
* **Addresses**: Mendeteksi tabrakan alamat IP ganda (*duplicate IP*).
* **Drops**: Mendeteksi pemadaman serentak kelompok host.
* **Restarts / Flapping**: Menandai link WiFi/LAN yang sering putus-nyambung.
* **Latency**: Mengukur lonjakan latensi gateway terhadap batas normal.

---

### 8. Benchmark QoS Bufferbloat & Pengukur Bandwidth
* Mengukur latensi dasar (*unloaded*) dibandingkan dengan latensi saat jalur penuh (*loaded*).
* Memberikan nilai grade bufferbloat dari **A+** (sangat prima) hingga **F** (antrean buffer kritis).

---

<a name="english"></a>
## 🇬🇧 English

UltiNetMon Pro integrates 10 enterprise SOC/NOC capabilities into a single lightweight platform.

### 1. Vector Topology Cartography with Time-Travel Drift Differ
![Topology Cartography](screenshots/topology_cartography.png)
* **Interactive Physics Canvas**: Real-time vector graph rendering powered by vis.js with dynamic cluster physics.
* **Hierarchical Node Tiering**:
  * **Tier 0**: WAN / Public Internet Uplink.
  * **Tier 1**: Primary Gateway Router (`192.168.0.1`).
  * **Tier 2**: Intermediate Access Points, Repeaters, and Managed Switches.
  * **Tier 3**: Endpoints, Workstations, Mobile devices, and IoT hardware.
* **Time-Travel Drift Differ**: Compares live network state against baseline snapshots:
  * 🟢 **NEW**: Nodes added since baseline.
  * 🔴 **OFFLINE**: Nodes absent since baseline.
  * 🟡 **DRIFT**: Devices that changed IP addresses or MAC properties.

---

### 2. Category Tiles & Living Cycle Donut Gauge
![Dashboard Overview](screenshots/dashboard_overview.png)
* **Real-time Cycle Ring**: Visual SVG donut ring monitoring background scanner health and countdown intervals.
* **Filter Tiles**: Categorized view by device role:
  * 🌐 Gateway & Routers
  * 🍎 Apple & Mac Ecosystem
  * 💻 PC & Workstations
  * 📱 Mobile Devices
  * 📟 IoT & Smart Home Nodes
* **24-Hour Sparkbars**: Visual presence history per device over the preceding 24 hours.

---

### 3. Cyber Threat Hunter & Active Defense Shield
![Cyber Threat Hunter](screenshots/threat_hunter_shield.png)
* **ARP Cache Poisoning Auditor**: Detects Man-in-the-Middle (MITM) attacks where duplicate MACs claim multiple unique IPs.
* **DNS Integrity Cross-Checker**: Audits local DNS resolution against encrypted DNS-over-HTTPS (DoH) via Cloudflare (`1.1.1.1`) and Google (`8.8.8.8`) to uncover transparent DNS spoofing.
* **Rogue DHCP Detection**: Identifies unauthorized secondary DHCP servers distributing conflicting gateway routes.
* **Active Defense Shield**: Generates static kernel ARP binding commands (`arp -s`) to prevent cache poisoning.
* **Host Quarantine Generator**: Generates kernel packet filtering rules (`pfctl` on macOS, `iptables` on Linux) to isolate compromised devices instantly.

---

### 4. Wireshark-Grade Packet Sniffer & PCAP Export
![Packet Sniffer](screenshots/packet_sniffer_wireshark.png)
* **Native L2/L3 Sniffer**: Captures packets directly without requiring external packet libraries.
* **Dual-Pane Hex Dump**: Standard 16-byte canonical hex view alongside printable ASCII.
* **Protocol Tree Dissection**: Unfolds Ethernet II, IPv4, ARP, ICMP, TCP, and UDP headers.
* **Binary PCAP Export**: Generates `.pcap` files with standard libpcap global headers, ready for import into Wireshark.

---

### 5. Passive TLS SNI Dissection & Cloud Telemetry
![Cloud Telemetry](screenshots/cloud_telemetry.png)
* **Zero-Touch Cloud Mapping**: Extracts Server Name Indication (SNI) from TLS Client Hello packets.
* **Ecosystem Telemetry**: Categorizes external cloud connections into major platforms:
  * Tuya Smart / Smart Life IoT
  * Apple iCloud & APNs Push
  * Google Cloud & Firebase
  * Amazon AWS
  * Cloudflare Edge
  * Xiaomi / Mijia
  * Microsoft Azure

---

### 6. Offline AI Network Co-Pilot
![AI Co-Pilot](screenshots/ai_copilot.png)
* **Zero Cloud Leakage**: Runs 100% locally with zero external telemetry or LLM API keys.
* **1-Click Triage Scenarios**:
  * 🩺 Latency & Jitter Diagnostic Audit
  * 🛡️ Zero-Trust Host Quarantine Execution
  * ⚡ Bufferbloat & QoS Optimization
  * 🚨 Rogue Device Identification
* **Interactive Diagnostic Console**: Natural language query engine interpreting live SOC state.

---

### 7. Vedetta Network Doctor
![Network Doctor](screenshots/network_doctor.png)
* **Addresses**: Detects duplicate IP conflicts.
* **Drops**: Analyzes simultaneous host disconnections.
* **Restarts / Flapping**: Flags unstable physical or wireless links.
* **Latency**: Gauges gateway round-trip time variance.

---

### 8. QoS Bufferbloat Benchmark & Bandwidth Meter
![QoS Benchmark](screenshots/qos_bufferbloat.png)
* Measures unloaded baseline latency vs. loaded network latency.
* Grades bufferbloat from **A+** (flawless QoS) down to **F** (critical buffer congestion).

---
