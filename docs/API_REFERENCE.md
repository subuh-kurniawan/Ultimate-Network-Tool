# 🔌 REST API Reference / Referensi REST API

[Bahasa Indonesia](#bahasa-indonesia) | [English](#english)

---

<a name="bahasa-indonesia"></a>
## 🇮🇩 Bahasa Indonesia

UltiNetMon Pro menyediakan antarmuka REST API pada port `7788` untuk integrasi otomatisasi, pengumpulan data telemetri, dan orkestrasi jarak jauh.

### URL Dasar
```
http://localhost:7788/api
```

### Daftar Endpoint Utama:
1. `GET /api/devices`: Mendapatkan seluruh daftar inventaris perangkat jaringan beserta skor keyakinan identitas (*evidence score*).
2. `POST /api/copilot/query`: Mengirimkan pertanyaan atau perintah analisis ke mesin AI Co-Pilot lokal.
3. `GET /api/telemetry/destinations`: Mengambil daftar tujuan cloud eksternal hasil diseksi pasif TLS SNI.
4. `GET /api/threats/audit`: Menjalankan audit ancaman siber (keracunan ARP, integritas DNS DoH, server DHCP liar).
5. `POST /api/service/stop`: Mematikan daemon server latar belakang secara aman.

---

<a name="english"></a>
## 🇬🇧 English

UltiNetMon Pro exposes a REST API on port `7788` for automation, telemetry scraping, and remote orchestration.

### Base URL
```
http://localhost:7788/api
```

---

### 1. `GET /api/devices`
Returns the complete inventory of active and persistent network hosts.

#### Response Example
```json
{
  "status": "success",
  "count": 14,
  "devices": [
    {
      "ip": "192.168.0.1",
      "mac": "28:80:23:45:67:89",
      "vendor": "ZTE Corporation",
      "hostname": "ZTE-Gateway",
      "role": "Gateway",
      "confidence": 98,
      "ttl": 64,
      "open_ports": [53, 80, 443],
      "first_seen": 1701100000,
      "last_seen": 1701168000,
      "status": "online"
    }
  ]
}
```

---

### 2. `POST /api/copilot/query`
Sends an operational or diagnostic query to the deterministic offline AI Co-Pilot.

#### Request Body
```json
{
  "query": "diagnose_latency",
  "context": {
    "target_ip": "192.168.0.1"
  }
}
```

#### Response Example
```json
{
  "status": "success",
  "scenario": "latency_diagnosis",
  "verdict": "NOMINAL",
  "summary": "Gateway baseline RTT is 1.82ms with 0.14ms jitter. No packet loss observed across last 50 iterations.",
  "recommended_action": "No immediate intervention required."
}
```

---

### 3. `GET /api/telemetry/destinations`
Retrieves passive TLS SNI telemetry mapping local LAN devices to external cloud platforms.

#### Response Example
```json
{
  "status": "success",
  "total_inspections": 348,
  "destinations": [
    {
      "domain": "a3.tuyaeu.com",
      "cloud_provider": "Tuya IoT Cloud",
      "device_ip": "192.168.0.52",
      "hits": 42,
      "last_observed": 1701168120
    }
  ]
}
```

---

### 4. `GET /api/threats/audit`
Executes an immediate cyber threat hunting sweep (ARP cache integrity, DNS-over-HTTPS cross-check, Rogue DHCP).

#### Response Example
```json
{
  "status": "success",
  "threat_level": "LOW",
  "arp_poisoning_detected": false,
  "rogue_dhcp_detected": false,
  "dns_integrity_verified": true,
  "quarantine_candidates": []
}
```

---

### 5. `POST /api/service/stop`
Gracefully stops the active UltiNetMon background service and unloads system hooks.

---
