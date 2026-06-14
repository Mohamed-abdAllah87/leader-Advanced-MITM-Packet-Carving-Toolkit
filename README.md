# leader-Advanced-MITM-Packet-Carving-Toolkit
# 🏴‍☠️ Black-Hat-Python: Advanced MITM & Packet Carving Toolkit

An advanced, production-grade network penetration testing toolkit developed in Python using the **Scapy** library. This project focuses on executing a highly stealthy **Man-in-the-Middle (MITM)** attack via automated ARP Cache Poisoning and perform automated post-exploitation **Network Forensic Analysis** to carve transmitted HTTP data.

Developed as part of an exhaustive study of *Black Hat Python*, this repository serves as a practical demonstration of Layer 2/Layer 3 network infrastructure manipulation and defensive bypasses.

---

## 🧠 Architectural Overview & Attack Workflow

The toolkit splits the attack lifecycle into two distinct phases executed by independent, dedicated scripts to maintain modularity and high performance.

┌────────────────────────────────────────────────────────┐
│                      ATTACK PHASE                      │
│  [leader_arp_poison.py] ──> Poisons ARP Cache (L2)     │
│                         ──> Forces Traffic via Attacker│
└───────────────────────────┬────────────────────────────┘
│ (Saves RAW PCAP)
▼
┌────────────────────────────────────────────────────────┐
│                    FORENSIC PHASE                      │
│  [recapper.py]          ──> Parses PCAP Binary         │
│                         ──> Reconstructs TCP Streams   │
│                         ──> Carves & Extracts Images   │
└────────────────────────────────────────────────────────┘

### 1. Network Poisoning Phase (`leader_arp_poison.py`)
* **The Vulnerability:** Exploits the implicit "Blind Trust" in the Address Resolution Protocol (ARP), leveraging **Gratuitous ARP Replies** (`op=2`) to rewrite the ARP tables of both the Target and the Gateway simultaneously.
* **Multi-Threading Engine:** Employs Python's `threading` library to spawn a background daemon thread that floods the network with forged ARP packets every 2 seconds, countering automatic OS cache evictions.
* **Packet Capture (Sniffing):** The main thread runs an isolated kernel-level BPF filter (`ip host <target_ip>`) capturing traffic silently and dumping the raw packets into an `intercepted.pcap` file without consuming memory leaks (`store=0`).

### 2. Forensic Carving Phase (`recapper.py`)
* **Stream Reassembly:** Reads the binary PCAP, decodes Layer 4 configurations, and surgically stitches isolated TCP packets back into unified application-layer HTTP streams using `collections.defaultdict`.
* **Payload Dissection:** Scans the stream for the RFC-compliant HTTP delimiter `\r\n\r\n` to isolate headers from raw payloads.
* **Decompression Engine:** Inspects `Content-Encoding` headers. If the server utilizes compression (`gzip` or `deflate`) to minimize bandwidth, the script passes the binary payload through the `zlib` library to inflate and restore the raw bytes before writing them to disk.

---

## 🛠️ Detailed Component Breakdown

### 🔹 `leader_arp_poison.py` (The Interceptor)
* **Dynamic Input Handling:** Completely decoupled from static configurations. Prompts the analyst for target variables dynamically.
* **Clean Layer-2 Encapsulation:** Explicitly binds the ARP layer inside an `Ether()` frame mapping the destination MAC (`dst=target_mac`), eliminating Scapy broadcast warnings and lowering detection rates by IDSs.
* **Network Graceful Restoration:** Intercepts `KeyboardInterrupt` (Ctrl+C) to trigger an automated `restore()` function, sending 5 clean Unicast ARP packets to heal the network and prevent target Denial of Service (DoS).

### 🔹 `recapper.py` (The Forensic Carver)
* **Header Parsing:** Extracts `Content-Type` via Regex to identify active multimedia streams.
* **Automated Extraction:** Isolates and extracts raw images (`JPEG`, `PNG`, `GIF`) from the unencrypted wire traffic, generating forensic file structures dynamically under `./extracted_pictures/`.

---

## 🔬 Real-World Security Realities & Bypasses (2026 Context)

During deployment and live testing, several defensive engineering controls were observed and documented:

1. **Kernel Bypass & Loopback Isolation:** Internal process testing over `127.0.0.1` bypasses the standard hardware network stack via Linux Inter-Process Communication (IPC). Scapy operates at Layer 2 and cannot sniff memory-mapped sockets. Attacks must be thrown across physical hardware interfaces.
2. **Modern Encryption Protections (TLS 1.3 & HSTS):** Applications utilizing modern TLS 1.3 encryption (e.g., Facebook iOS App) encapsulate payloads into cryptographic ciphertext. While the sniffer successfully intercepts the packets, the `recapper` will read randomized binary data, preventing plain-text carving.
3. **Certificate Pinning:** Hardcoded public key validation inside enterprise applications detects the fake root CAs generated during active interception and terminates the session immediately to block MITM proxies.

---

## 🚀 Installation & Tactical Deployment

### Prerequisites
Ensure your Kali Linux or pentesting environment has Python 3.x and Scapy installed inside a Virtual Environment:
```bash
python3 -m venv venv
source venv/bin/activate
pip install scapy


Step 1: Enable Kernel IP Forwarding
Before launching the poisoner, you must instruct the Linux kernel to act as a router, forwarding traffic between the target and the gateway to prevent connection drops:

sudo sysctl -w net.ipv4.ip_forward=1


Step 2: Execute the MITM Attack

sudo ./venv/bin/python3 leader_arp_poison.py
# Enter Target IP: 192.168.1.107
# Enter Gateway IP: 192.168.1.1

Let the sniffer collect packets, then hit Ctrl+C to cleanly exit and save the intercepted.pcap file.

Step 3: Run the Forensic Carver

python3 recapper.py

Navigate to the /extracted_pictures/ folder to analyze the forensic output.

⚖️ Educational Disclaimer
This repository is created exclusively for educational purposes, academic research, and authorized defensive security testing. Conducting MITM attacks or packet sniffing against unauthorized targets is strictly illegal and punishable by law. The author accepts no liability for any misuse of this toolkit.

