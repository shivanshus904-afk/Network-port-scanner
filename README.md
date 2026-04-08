# 🔍 Network Port Scanner

A multi-threaded Python network port scanner that identifies open ports, detects running services, and provides security recommendations — built as a cybersecurity learning tool.

## 🚀 Features

- ✅ Multi-threaded scanning (100 concurrent threads — fast!)
- ✅ Service detection for 20+ common protocols (HTTP, SSH, FTP, RDP, etc.)
- ✅ 4 scan modes: Quick, Top 100, Full (1-1024), Custom range
- ✅ Hostname resolution (domain → IP)
- ✅ Security risk flags for dangerous open ports
- ✅ Actionable security recommendations in the report

## ⚠️ Legal Disclaimer

> **Only scan systems you own or have explicit written permission to scan.**
> Unauthorized port scanning may be illegal in your country.
> Use `scanme.nmap.org` for safe, legal testing.

## 🛠️ Tech Stack

- Python 3.x
- `socket` (built-in)
- `concurrent.futures` (built-in — for threading)

## 📦 Installation

```bash
git clone https://github.com/YOUR_USERNAME/network-port-scanner.git
cd network-port-scanner
python port_scanner.py
```

No external dependencies required!

## 📸 Sample Output

```
  Target     : scanme.nmap.org
  IP Address : 45.33.32.156
  Ports scan : 20
  Scan time  : 3.41 seconds
──────────────────────────────────────
  Open Ports (3 found):

  PORT     SERVICE         STATUS
  ─────────────────────────────────
  22       SSH             OPEN
  80       HTTP            OPEN (unencrypted)
  9929     Unknown         OPEN

  Security Recommendations:
  ℹ  SSH (22) open — ensure key-based auth
  ℹ  HTTP (80) open but HTTPS (443) closed — enable SSL/TLS
```

## 🗺️ Roadmap

- [ ] Export scan results to JSON/CSV
- [ ] Banner grabbing (detect software versions)
- [ ] OS fingerprinting
- [ ] Scan scheduling / cron support

## 💡 What I Learned

- Learned how ports work in networking
- Understood how services run on different ports
- Gained basic knowledge of network security concepts

## 🚧 Challenges Faced

- Understanding how socket connections work
- Handling timeouts for closed ports
- Improving scanning speed for multiple ports

## Future Improvements

- Add multi-threading for faster scanning
- Detect services running on ports
- Add GUI for better usability

## 📄 License

MIT License

---
*Built while learning cybersecurity and cloud concepts*
