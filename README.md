![SubEnum](https://img.shields.io/badge/SubEnum-v1.0-green?style=for-the-badge&logo=terminal&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.8+-blue?style=for-the-badge&logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)
![Made By](https://img.shields.io/badge/Made%20By-b0dj0x-purple?style=for-the-badge&logo=github&logoColor=white)

<div align="center">

```
██████╗  █████╗ ███████╗██╗   ██╗███████╗███╗   ██╗████████╗██╗   ██╗███╗   ███╗
██╔══██╗██╔══██╗██╔════╝██║   ██║██╔════╝████╗  ██║╚══██╔══╝██║   ██║████╗ ████║
██████╔╝███████║███████╗██║   ██║███████╗██╔██╗ ██║   ██║   ██║   ██║██╔████╔██║
██╔═══╝ ██╔══██║╚════██║██║   ██║╚════██║██║╚██╗██║   ██║   ██║   ██║██║╚██╔╝██║
██║     ██║  ██║███████║╚██████╔╝███████║██║ ╚████║   ██║   ╚██████╔╝██║ ╚═╝ ██║
╚═╝     ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚══════╝╚═╝  ╚═══╝   ╚═╝    ╚═════╝ ╚═╝     ╚═╝
  ░░░░░  ░░░░░  ░░░░░░░  ░░░░░  ░░░░░░░  ░░░░░  ░░░░░  ░░░░░  ░░░░░  ░░░░░░░  
```

**Advanced Subdomain Enumeration · 20+ Free Sources · DNS Brute-force**

*Like subfinder + sublist3r + amass — but one tool, zero API keys, all free*

[![Twitter](https://img.shields.io/badge/Twitter-b0dj0x-1DA1F2?style=flat-square&logo=twitter&logoColor=white)](https://x.com/b0dj0x)
[![GitHub](https://img.shields.io/badge/GitHub-b0dj0x-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/b0dj0x)
[![Website](https://img.shields.io/badge/Website-b0dj0x.cc-00ff88?style=flat-square)](https://b0dj0x.cc)

</div>

---

## What is SubEnum?

SubEnum is a **subdomain enumeration tool** that combines 20+ free sources with DNS brute-force — a Python alternative to subfinder, sublist3r, and amass. No API keys required, works out of the box.

### Features

- **20+ free sources** — crt.sh, CertSpotter, HackerTarget, AlienVault OTX, VirusTotal, URLScan, ThreatCrowd, DNSDumpster, Anubis, Wayback Machine, CommonCrawl, GitHub, RapidDNS, Subdomain Center, Sublist3r, BufferOver, BeVigil, Chaos
- **DNS brute-force** — 265+ common subdomain words, parallel resolution
- **DNS verification** — verify all results are alive with A/CNAME/MX records
- **Parallel execution** — configurable threads for fast enumeration
- **Rich output** — color-coded tables with source breakdown
- **Export** — JSON, CSV, TXT formats
- **Zero config** — no API keys, no setup, just run

---

## Installation

```bash
git clone https://github.com/b0dj0x/subenum.git
cd subenum
pip install -r requirements.txt
```

---

## Usage

### Basic enumeration
```bash
python3 subenum.py example.com
```

### With DNS brute-force
```bash
python3 subenum.py example.com --brute
```

### Full scan (brute + verify)
```bash
python3 subenum.py example.com --all
```

### With verification
```bash
python3 subenum.py example.com --verify
```

### Export results
```bash
python3 subenum.py example.com --export json
python3 subenum.py example.com --export csv --output subs.csv
python3 subenum.py example.com --export txt
```

### Custom threads
```bash
python3 subenum.py example.com -t 50 --all
```

### List all sources
```bash
python3 subenum.py --list-sources
```

### Use specific sources only
```bash
python3 subenum.py example.com --sources "crt.sh,HackerTarget,AlienVault OTX"
```

---

## Sources

| # | Source | Type | API Key Needed |
|---|--------|------|----------------|
| 1 | crt.sh | Certificate Transparency | No |
| 2 | CertSpotter | Certificate Transparency | No |
| 3 | HackerTarget | Passive DNS | No |
| 4 | AlienVault OTX | Threat Intelligence | No |
| 5 | VirusTotal | Threat Intelligence | No |
| 6 | URLScan | Web Scanning | No |
| 7 | ThreatCrowd | Threat Intelligence | No |
| 8 | DNSDumpster | DNS Research | No |
| 9 | Anubis | Subdomain Enumeration | No |
| 10 | Wayback Machine | Web Archive | No |
| 11 | CommonCrawl | Web Crawl Index | No |
| 12 | GitHub | Code Search | No |
| 13 | RapidDNS | DNS Lookup | No |
| 14 | Subdomain Center | Subdomain DB | No |
| 15 | Sublist3r | Subdomain Enumeration | No |
| 16 | BufferOver TLS | TLS Certificate Data | No |
| 17 | BufferOver DNS | DNS Data | No |
| 18 | BeVigil | Mobile Intelligence | No |
| 19 | AlienVault Direct | Threat Intelligence | No |
| 20 | Chaos (ProjectDiscovery) | Subdomain DB | No |
| 21 | DNS Brute-force | Active Enumeration | No |

---

## Example Output

```
Target: example.com
Threads: 20

Running enumeration...
crt.sh: 6 found ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ 20/20 0:00:04

Source Results
╭──────────────────────────┬──────────┬────────────╮
│ Source                   │ Found    │ Status     │
├──────────────────────────┼──────────┼────────────┤
│ crt.sh                   │ 6        │ OK         │
│ CertSpotter              │ 2        │ OK         │
│ HackerTarget             │ 1        │ OK         │
│ URLScan                  │ 2        │ OK         │
│ CommonCrawl              │ 2        │ OK         │
│ RapidDNS                 │ 2        │ OK         │
│ DNS Brute-force          │ 1        │ OK         │
│ TOTAL                    │ 16       │            │
╰──────────────────────────┴──────────┴────────────╯

Found 6 Subdomains of example.com
╭────┬────────────────────────────────────────────┬──────────┬──────────────╮
│ #  │ Subdomain                                  │ Status   │ IPs          │
├────┼────────────────────────────────────────────┼──────────┼──────────────┤
│ 1  │ dev.example.com                            │ ALIVE    │ 93.184.216.34│
│ 2  │ m.example.com                              │ ALIVE    │ 93.184.216.34│
│ 3  │ www.example.com                            │ ALIVE    │ 93.184.216.34│
╰────┴────────────────────────────────────────────┴──────────┴──────────────╯
```

---

## Comparison

| Feature | SubEnum | subfinder | sublist3r | amass |
|---------|---------|-----------|-----------|-------|
| Free sources | 20+ | 40+ | 6 | 50+ |
| API keys needed | None | Some | None | Some |
| DNS brute-force | ✅ | ✅ | ✅ | ✅ |
| DNS verification | ✅ | ❌ | ❌ | ✅ |
| Parallel execution | ✅ | ✅ | ❌ | ✅ |
| Export formats | JSON/CSV/TXT | JSON/TXT | TXT | JSON/CSV |
| Python only | ✅ | ❌ (Go) | ✅ | ❌ (Go) |
| Zero config | ✅ | ❌ | ✅ | ❌ |

---

## When to Use

- **Bug Bounty** — Map attack surface, find hidden subdomains
- **Pentesting** — Enumerate target before engagement
- **Recon** — Passive reconnaissance without touching target
- **CTF** — Solve subdomain enumeration challenges
- **Red Team** — Infrastructure discovery

---

## Disclaimer

This tool is for **authorized security testing and educational purposes only**. Unauthorized access to computer systems is illegal.

---

## Author

**b0dj0x** — Bug Bounty Hunter · OSINT Researcher · Red Team

- 🌐 [b0dj0x.cc](https://b0dj0x.cc)
- 🐙 [github.com/b0dj0x](https://github.com/b0dj0x)
- 🐦 [@b0dj0x](https://x.com/b0dj0x)

---

<div align="center">

**Made with by [b0dj0x](https://b0dj0x.cc)**

</div>
