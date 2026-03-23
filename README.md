# 🛡️ ARP Spoof Detector (C + libpcap)

A simple ARP spoof detection tool written in C using libpcap.
This tool monitors ARP traffic in real-time and detects possible spoofing attacks by verifying IP-MAC mappings.

---

## 🚀 Features

* Live packet sniffing using libpcap
* Detects ARP spoofing attacks
* Maintains IP-MAC mapping table
* Logs alerts to file
* CLI-based interface selection

---

## ⚙️ Requirements

* Linux (Ubuntu/Kali)
* GCC Compiler
* libpcap

Install dependencies:

```bash
sudo apt install libpcap-dev
```

---

## 🔧 Compilation

```bash
gcc arp_detector.c -o arp_detector -lpcap
```

---

## ▶️ Usage

### List Interfaces

```bash
./arp_detector -l
```

### Run Detector

```bash
sudo ./arp_detector -i eth0
```

---

## 🧪 Testing (ARP Spoof Simulation)

On attacker machine (Kali Linux):

```bash
sudo arpspoof -i eth0 -t <target_ip> <gateway_ip>
```

On victim machine:

```bash
sudo ./arp_detector -i eth0
```

---

## 🚨 Detection Output

```
[!!!] ARP SPOOF DETECTED !!!
```

---

## 📂 Project Structure

```
arp-spoof-detector/
│── arp_detector.c
│── README.md
│── screenshots/
```

---

## 📌 Future Improvements

* GUI Dashboard
* Email alerts
* Packet filtering (BPF)
* Persistent IP-MAC database

---

## 👨‍💻 Author

Arshad S
