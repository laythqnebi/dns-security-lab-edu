# DNS Spoofing Lab — Educational (Isolated VM Only)

⚠️ **DISCLAIMER**

This project is a **university lab exercise** demonstrating how DNS
spoofing works in an **isolated Virtual Machine environment**. It is NOT
intended for use against real networks. Using it against networks you do
not own is **illegal** and unethical.

---

## 📋 Overview

A Python script that intercepts DNS responses via NetfilterQueue and
replaces the answer with a spoofed IP, redirecting the victim to a
different server. Demonstrates DNS cache poisoning / pharming in a
controlled lab.

| Component | Description |
|-----------|-------------|
| `dns_spoofer_edu.py` | Main script |
| `netfilterqueue` | Kernel packet queue interface |
| `scapy` | DNS packet crafting/manipulation |

---

## 🎯 What This Lab Demonstrates

1. **DNS protocol** — how domain names resolve to IPs
2. **NetfilterQueue** — intercepting UDP port 53 traffic
3. **DNS response modification** — replacing answer records
4. **`ancount` / `rrname` / `rdata`** — DNS record fields
5. **Checksum recomputation** — keeping packets valid after edit

---

## 🛡️ Safety Measures

- ✅ Only tested in isolated **Host-Only VM network**
- ✅ Spoof IP and target domain from **environment variables**
- ✅ No hardcoded real IPs or real domains
- ✅ Exact-match on domain (no accidental subdomain match)
- ✅ Clear iptables setup/teardown instructions
- ✅ `finally` block guarantees queue unbind

---

## ⚙️ Requirements

- Python 3.8+
- `scapy` and `netfilterqueue`:
  ```bash
  sudo pip3 install scapy netfilterqueue

  sudo sysctl -w net.ipv4.ip_forward=1


  sudo iptables -I FORWARD -p udp --dport 53 -j NFQUEUE --queue-num 0
  sudo SPOOF_IP=192.168.56.20 TARGET_DOMAIN=example.lab python3 dns_spoofer_edu.py
  # On victim VM:
   nslookup example.lab
