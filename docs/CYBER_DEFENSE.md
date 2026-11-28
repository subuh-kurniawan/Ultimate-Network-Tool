# 🛡️ Cyber Threat Hunting & Active Defense / Panduan Pertahanan Siber Aktif

[Bahasa Indonesia](#bahasa-indonesia) | [English](#english)

---

<a name="bahasa-indonesia"></a>
## 🇮🇩 Bahasa Indonesia

UltiNetMon Pro dilengkapi mesin pemburu ancaman otonom yang dirancang sesuai standar penanganan insiden **NIST SP 800-61 Rev. 2**.

### 1. Deteksi Keracunan Cache ARP (ARP Poisoning)
Mesin secara periodik memeriksa tabel tetangga ARP kernel. Jika satu alamat MAC terikat ke lebih dari satu alamat IP unik aktif (di luar broadcast/multicast), sistem langsung menandai adanya potensi serangan Man-in-the-Middle (MITM).

### 2. Verifikasi Integritas DNS (DoH RFC 8484)
Resolusi DNS lokal untuk domain uji diverifikasi silang dengan kueri terenkripsi HTTPS ke resolver Cloudflare (`1.1.1.1`) dan Google (`8.8.8.8`). Ketidakcocokan hasil alamat IP mengungkap adanya pembajakan DNS oleh ISP atau penyerang lokal.

### 3. Pertahanan Aktif: Penguncian ARP Statis
Untuk mencegah penimpaan cache ARP oleh penyerang, UltiNetMon menghasilkan skrip penguncian tabel ARP statis otomatis.

### 4. Generator Karantina Host Terisolasi
Jika suatu perangkat terindikasi disusupi atau membahayakan jaringan, UltiNetMon menghasilkan aturan firewall kernel (`pfctl` di macOS dan `iptables` di Linux) untuk mengisolasi perangkat tersebut dari lalu lintas jaringan dalam 1 klik.

---

<a name="english"></a>
## 🇬🇧 English

UltiNetMon Pro features an autonomous threat hunting engine designed according to the containment principles of **NIST SP 800-61 Rev. 2**.

```
    [ Local LAN ]
          │
          ├──> 1. ARP Cache Inspector ──> Detects Duplicate MAC claiming multiple IPs (MITM)
          │
          ├──> 2. DoH Cross-Checker   ──> Resolves via Cloudflare/Google to detect DNS Spoofing
          │
          ├──> 3. Rogue DHCP Sniffer  ──> Intercepts unauthorized Offer/ACK packets
          │
          └──> Active Defense Engine
                     ├──> Generates Static ARP Bindings (`arp -s`)
                     └──> Generates Host Quarantine Rules (`pfctl` / `iptables`)
```

### 1. ARP Cache Poisoning Detection
The engine periodically inspects the kernel ARP/neighbor table. If a single MAC address is mapped to multiple active IPv4 addresses (excluding broadcast and multicast ranges), an alert is triggered immediately:
$$\exists \text{ MAC}_k : |\{ \text{IP}_i : \text{ARP}(\text{IP}_i) = \text{MAC}_k \}| > 1$$

### 2. DNS Integrity Cross-Check (DoH RFC 8484)
Local DNS queries for authoritative canary hostnames (e.g., `cloudflare.com`, `google.com`) are executed via standard UDP port 53 and compared against out-of-band encrypted HTTPS requests to `https://cloudflare-dns.com/dns-query` and `https://dns.google/resolve`. Any address divergence indicates local transparent DNS proxying or MITM tampering.

### 3. Active Defense: Static ARP Hardening
To prevent cache overwrite attacks on critical nodes, UltiNetMon generates static binding scripts:
* **macOS / Linux**: `sudo arp -s <GATEWAY_IP> <GATEWAY_MAC>`
* **Windows**: `netsh interface ipv4 add neighbors "<INTERFACE>" <GATEWAY_IP> <GATEWAY_MAC>`

### 4. Zero-Trust Host Quarantine Engine
When a node is compromised, UltiNetMon generates a kernel-level isolate rule dropping all traffic except management:
* **macOS (`pfctl`)**:
  ```bash
  echo "block drop from 192.168.0.x to any" | sudo pfctl -a ultinetmon_quarantine -f -
  ```
* **Linux (`iptables`)**:
  ```bash
  sudo iptables -I FORWARD -s 192.168.0.x -j DROP
  sudo iptables -I INPUT -s 192.168.0.x -j DROP
  ```

---
