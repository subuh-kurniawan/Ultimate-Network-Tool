# 📜 Credits & Attributions / Penghargaan & Referensi Proyek

[Bahasa Indonesia](#bahasa-indonesia) | [English](#english)

---

<a name="bahasa-indonesia"></a>
## 🇮🇩 Bahasa Indonesia

**UltiNetMon Pro (Ultimate Network Tool)** dibangun berlandaskan inovasi, metodologi, dan kode dasar dari beberapa proyek open-source terkemuka, riset keamanan siber, dan standar protokol RFC. Kami menyampaikan rasa hormat dan terima kasih yang mendalam kepada seluruh pembuat, pengelola, dan komunitas di balik inovasi berikut:

### 🏛️ Fondasi Utama Proyek & Leluhur Kode

#### 1. [Sived80/vedetta](https://github.com/Sived80/vedetta)
* **Penulis / Proyek**: `Sived80` dan Kontributor Open-Source Vedetta.
* **Komponen & Konsep yang Diadopsi**:
  * **Arsitektur UI Responsif 2-Kolom (Sticky)**: Tata letak pemisahan data telemetri permanen di sebelah kiri dan inventaris perangkat dinamis di sebelah kanan.
  * **Living Cycle Donut Gauge**: Cincin SVG visual pemantau siklus pemindaian jaringan dan batas toleransi keberadaan host.
  * **Mesin Penilai Bukti Transparan (Evidence Scoring Engine)**: Sistem kalkulasi kepastian identitas perangkat (0–100%) dengan daftar bukti terverifikasi (*verifiable clues*), pemisahan merk chip vs merk dagang konsumen, serta deteksi MAC acak/privat.
  * **Network Doctor (4 Pilar Diagnostik)**: Diagnostik latar belakang otomatis untuk tabrakan alamat IP (`Addresses`), pemadaman serentak kelompok host (`Drops`), koneksi tidak stabil/flapping (`Restarts`), dan variasi latensi gateway (`Latency`).
  * **Wake-on-LAN (WoL)**: Mesin transmisi broadcast paket UDP Magic Packet RFC 7.
  * **Sentinel Watch & Privacy Exporter**: Deteksi perangkat baru dalam 24 jam terakhir, daftar abaikan (*ignore list*), dan ekspor data tersamar (anonymized JSON/CSV) yang tetap menjaga keaslian vendor OUI.
  * **Database Offline IEEE OUI**: Dataset vendor MAC sebesar 1.8 MB untuk pengenalan vendor tanpa koneksi internet.

#### 2. [291-Group/LAN-Orangutan](https://github.com/291-Group/LAN-Orangutan)
* **Penulis / Proyek**: 291-Group.
* **Komponen & Konsep yang Diadopsi**:
  * **Penyimpanan Status & Inventaris Permanen**: Ketahanan data inventaris di penyimpanan lokal berformat JSON.
  * **Mesin Diff Snapshot Jaringan (Time-Travel)**: Logika pembanding diferensial snapshot waktu $T_0$ vs $T_1$ untuk mendeteksi perangkat baru tanpa izin, pembajakan IP, dan perubahan hardware.
  * **Pelabelan & Catatan Kustom**: Kemampuan operator memberikan alias khusus dan catatan teknis pada masing-masing perangkat.

#### 3. [HaxL0p4/L0p4Map](https://github.com/HaxL0p4/L0p4Map)
* **Penulis / Proyek**: HaxL0p4.
* **Komponen & Konsep yang Diadopsi**:
  * **Konsep Graf Topologi Hierarkis**: Pemetaan visual multi-tingkat (WAN $\to$ Gateway $\to$ AP/Switch Perantara $\to$ Klien Akhir).
  * **Heuristik Inferensi Peran (Role Inference)**: Pengelompokan perangkat otomatis berdasarkan pola port terbuka (53, 67, 80, 443, 8080) dan karakteristik MAC.
  * **Fingerprinting Sistem Operasi Berbasis TTL**: Klasifikasi keluarga OS pasif lewat Time-To-Live paket IP (TTL $\le 64$: Linux/Android/iOS; TTL $\le 128$: Windows; TTL $\le 255$: Cisco/Network Appliance).
  * **Port Scanner Reconnaissance Multithread**: Pemindaian port TCP SYN/Connect konkuren berkecepatan tinggi.

#### 4. [Y0oshi/Project-Deep-Focus](https://github.com/Y0oshi/Project-Deep-Focus)
* **Penulis / Proyek**: Y0oshi.
* **Komponen & Konsep yang Diadopsi**:
  * **Probe Kerentanan IoT Mini-Shodan**: Modul audit layanan berisiko tinggi tanpa ketergantungan library luar:
    * **Probe FTP Anonymous** (Port 21): Handshake RFC 959 memeriksa izin masuk `230 User logged in`.
    * **Probe VNC Tanpa Sandi RFB** (Port 5900): Negosiasi RFB mendeteksi `Security Type: None (1)`.
    * **Probe RTSP Kamera CCTV Tanpa Sandi** (Port 554): Interogasi metode `OPTIONS` mendeteksi stream terbuka `200 OK` vs terkunci `401 Unauthorized`.
    * **Probe MQTT Terbuka** (Port 1883): Dispatch paket `CONNECT` MQTT v3.1.1 mendeteksi broker IoT publik tanpa autentikasi.
    * **Pengambilan Banner & KEX SSH** (Port 22): Parsing string identifikasi protokol SSH.
    * **Ekstraksi Judul Web & Header Server** (Port 80, 443, 8080, 8443).

### 🛡️ Standar Keamanan & Alat Eksternal

#### 5. Proyek Wireshark & Libpcap
* **Referensi**: [Wireshark Foundation](https://www.wireshark.org/) & [Tcpdump/Libpcap](https://www.tcpdump.org/).
* **Diadopsi pada UltiNetMon**:
  * **Format Header Global PCAP**: Standar biner penangkapan paket (`magic_number: 0xa1b2c3d4`, `version: 2.4`, `linktype: 1`).
  * **Hierarki Diseksi Protokol**: Struktur pohon inspeksi (Frame $\to$ Ethernet II $\to$ IPv4/ARP/ICMP $\to$ TCP/UDP $\to$ Payload Aplikasi).
  * **Dump Heksadesimal & ASCII**: Tampilan kanonikal 16-byte hex dengan padanan karakter ASCII cetak menyerupai antarmuka asli Wireshark.

#### 6. NIST Special Publication 800-61 Rev. 2
* **Referensi**: National Institute of Standards and Technology (NIST) — *Panduan Penanganan Insiden Keamanan Komputer*.
* **Diadopsi pada UltiNetMon**:
  * Metodologi isolasi host dan penahanan ancaman pada **Generator Karantina Host** (`pfctl` di macOS dan aturan drop `iptables` di Linux).
  * Formulasi matriks risiko dan penentuan prioritas mitigasi insiden jaringan.

#### 7. Cloudflare DNS & Google Public DNS (DoH)
* **Referensi**: RFC 8484 (*DNS Queries over HTTPS*).
* **Diadopsi pada UltiNetMon**:
  * Resolver DNS terenkripsi (`cloudflare-dns.com` dan `dns.google`) untuk mendeteksi pembajakan DNS lokal, ISP transparent proxying, dan cache poisoning.

#### 8. Komunitas Vis.js
* **Referensi**: [vis.js Network](https://visjs.github.io/vis-network/docs/network/).
* **Diadopsi pada UltiNetMon**:
  * Mesin simulasi fisika kanvas untuk visualisasi graf topologi vektor dinamis real-time.

---
*Dibuat dan disusun dengan penuh dedikasi oleh Subuh Kurniawan bersama komunitas open source UltiNetMon.*

---

<a name="english"></a>
## 🇬🇧 English

**UltiNetMon Pro (Ultimate Network Tool)** is built upon the ingenuity, methodologies, and foundational codebases of several pioneering open-source projects, network security research tools, and RFC standards. We express our deepest gratitude and recognition to the authors, maintainers, and communities behind these innovations.

### 🏛️ Core Project Inspirations & Codebase Ancestry

#### 1. [Sived80/vedetta](https://github.com/Sived80/vedetta)
* **Author / Project**: `Sived80` and the Vedetta Open-Source Contributors.
* **Adopted Components & Concepts**:
  * **2-Column Sticky Responsive UI Architecture**: Split dashboard layout separating persistent live telemetry from dynamic categorised device inventories.
  * **Living Cycle Donut Gauge**: Real-time visual SVG cycle ring monitoring scan iteration progress and host availability thresholds.
  * **Transparent Evidence Scoring Engine**: Probability and confidence scoring system (0–100%) attributing verifiable clues, chip manufacturer vs. consumer brand separation, and randomized/private MAC detection.
  * **Network Doctor (4-Pillar Diagnostics)**: Automated background diagnostics auditing IP address collisions (`Addresses`), concurrent node dropouts (`Drops`), connection instability/flapping (`Restarts`), and gateway round-trip jitter (`Latency`).
  * **Wake-on-LAN (WoL)**: RFC 7 UDP Magic Packet broadcasting engine.
  * **Sentinel Watch & Privacy Exporter**: 24-hour new device detection, ignore filter lists, and vendor-preserving anonymized JSON/CSV export.
  * **Offline IEEE OUI Dataset**: The foundational 1.8 MB MAC address vendor database allowing zero-network vendor resolution.

#### 2. [291-Group/LAN-Orangutan](https://github.com/291-Group/LAN-Orangutan)
* **Author / Project**: 291-Group.
* **Adopted Components & Concepts**:
  * **Persistent Host Inventory & State Storage**: State persistence across restarts using structured local JSON storage.
  * **Network Snapshot & Time-Travel Diff Engine**: The snapshot differential logic comparing state $T_0$ vs $T_1$ to detect unauthorized devices, IP address hijacking, and hardware changes.
  * **Custom Alias & Node Labeling**: Metadata override mechanism allowing network operators to annotate and tag critical nodes.

#### 3. [HaxL0p4/L0p4Map](https://github.com/HaxL0p4/L0p4Map)
* **Author / Project**: HaxL0p4.
* **Adopted Components & Concepts**:
  * **Hierarchical Topology Graph Concept**: Multi-tier visual mapping organizing the physical and logical layers (WAN $\to$ Gateway $\to$ Intermediate AP/Switch $\to$ Endpoints).
  * **Role Inference Heuristics**: Automatic categorization of network devices based on listening socket signatures, open management ports (53, 67, 80, 443, 8080), and MAC characteristics.
  * **TTL-based Operating System Fingerprinting**: Passive OS family classification via IP packet Time-To-Live responses (TTL $\le 64$: Linux/Android/iOS; TTL $\le 128$: Windows; TTL $\le 255$: Cisco/Network Appliance).
  * **Multi-threaded Reconnaissance Port Scanner**: High-speed concurrent TCP SYN/Connect socket probing engine.

#### 4. [Y0oshi/Project-Deep-Focus](https://github.com/Y0oshi/Project-Deep-Focus)
* **Author / Project**: Y0oshi.
* **Adopted Components & Concepts**:
  * **Mini-Shodan IoT Vulnerability Probers**: Zero-dependency lightweight protocol probes inspecting high-risk services without heavy dependencies:
    * **FTP Anonymous Probe** (Port 21): RFC 959 handshake checking `230 User logged in`.
    * **VNC No-Auth RFB Probe** (Port 5900): RFB protocol negotiation checking `Security Type: None (1)`.
    * **RTSP CCTV Unauthenticated Video Stream** (Port 554): `OPTIONS` method interrogation checking for unauthenticated `200 OK` vs `401 Unauthorized`.
    * **MQTT Open Broker** (Port 1883): MQTT v3.1.1 `CONNECT` packet dispatch verifying public broker access.
    * **SSH Banner & KEX Grabbing** (Port 22): SSH identification string parsing.
    * **Web Title & Server Header Extraction** (Ports 80, 443, 8080, 8443).

### 🛡️ Security Standards & External Tools

#### 5. Wireshark & Libpcap Project
* **Reference**: [Wireshark Foundation](https://www.wireshark.org/) & [Tcpdump/Libpcap](https://www.tcpdump.org/).
* **Adopted In UltiNetMon**:
  * **PCAP Global Header Format**: Standard binary packet capture specification (`magic_number: 0xa1b2c3d4`, `version: 2.4`, `linktype: 1` for Ethernet).
  * **Protocol Dissection Hierarchy**: Standardized tree dissection format (Frame $\to$ Ethernet II $\to$ IPv4/ARP/ICMP $\to$ TCP/UDP $\to$ Application Payload).
  * **Hex & ASCII Canonical Dump**: Dual-pane byte offset, 16-byte hexadecimal chunking, and printable ASCII representation identical to Wireshark's packet inspector.

#### 6. NIST Special Publication 800-61 Rev. 2
* **Reference**: National Institute of Standards and Technology (NIST) — *Computer Security Incident Handling Guide*.
* **Adopted In UltiNetMon**:
  * Incident containment and host isolation methodology applied in **Host Quarantine Generator** (`pfctl` packet filtering on macOS and `iptables` drop rules on Linux).
  * Threat hunter triage scoring and risk matrix formulation.

#### 7. Cloudflare DNS & Google Public DNS (DoH)
* **Reference**: RFC 8484 (*DNS Queries over HTTPS*).
* **Adopted In UltiNetMon**:
  * Encrypted DNS resolvers (`https://cloudflare-dns.com/dns-query` and `https://dns.google/resolve`) used by the **DNS Integrity Verifier** to detect transparent DNS hijacking, poisoned ISP upstream caches, and local DNS spoofing.

#### 8. Vis.js Community
* **Reference**: [vis.js Network](https://visjs.github.io/vis-network/docs/network/).
* **Adopted In UltiNetMon**:
  * Force-directed physics canvas for real-time vector node cartography, hierarchical layout clustering, and custom node styling.

---
