# 🕵️ Network Packet Analysis Tool

![Python](https://img.shields.io/badge/Python-3.10+-blue?logo=python&logoColor=white)
![Scapy](https://img.shields.io/badge/Built%20with-Scapy-success)
![Status](https://img.shields.io/badge/Status-Complete-brightgreen)

A Python tool using Scapy to analyze `.pcap` files and detect suspicious network activity — port scans and brute-force connection attempts — plus live traffic capture.

## 🎯 Features
- 📡 Offline `.pcap` file analysis
- 🔍 Port scan detection (SYN probes across many ports from one source)
- 🔑 Brute-force detection (repeated connections to the same port in a short window)
- 📊 Top-talkers traffic summary
- 🎙️ Live packet capture mode

## 🚀 Usage

### Analyze a pcap file
```bash
python3 src/analyzer.py sample_pcaps/hydra_capture.pcap
```

### Live capture
```bash
sudo python3 src/live_capture.py -i eth0 -c 20
```

## 📸 Sample Output
Detected a Hydra SSH brute-force attack from a captured pcap taken during the [Red vs Blue lab](https://github.com/annamanil/redblue-cybersec-lab) project — correctly flagged 192.168.56.130 → 192.168.56.129:22 with 44 connection attempts in ~2 minutes.

## 🧪 Tested Against
Real pcap captured during live Hydra SSH brute-force attack on Metasploitable2.
## ⚠️ Known Limitations
- Brute-force detection currently flags connections to any port — could be refined to prioritize well-known service ports (22, 21, 3306, etc.) to reduce false positives from normal client response traffic.
- Port scan detection requires SYN-only traffic in the capture; tested successfully against Nmap scans but not present in the SSH brute-force sample.