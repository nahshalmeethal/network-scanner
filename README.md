# 📡 Network Scanner

![Version](https://img.shields.io/badge/version-1.0.0-blue)
![Python](https://img.shields.io/badge/python-3.10%2B%20stdlib%20only-green)
![Tests](https://img.shields.io/badge/tests-32%20passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

A concurrent TCP/UDP port scanner in Python (standard library only),
with host discovery, banner grabbing, service/version detection, an
OS guess, and JSON/CSV/HTML reports. Fast enough to be useful, small
enough to read in one sitting.

> ⚠️ **WARNING — scan ONLY networks and systems you own or have
> explicit permission to test.** Unauthorised port scanning may be
> illegal. This tool defaults to localhost (`127.0.0.1`), and host
> discovery refuses public IP ranges unless `--allow-remote` is passed.

## 📑 Table of Contents

- [📖 About](#-about)
- [✨ Features](#-features)
- [🧰 Tech Stack](#-tech-stack)
- [🗺️ Architecture](#️-architecture)
- [🛡️ Security Design](#️-security-design)
- [📦 Installation](#-installation)
- [⚙️ How It Works](#️-how-it-works)
- [▶️ Usage](#️-usage)
- [🧪 Testing](#-testing)
- [📁 Project Structure](#-project-structure)
- [🚀 Future Enhancements](#-future-enhancements)
- [📝 Changelog](#-changelog)

## 📖 About

Knowing which ports are open is the first step of securing a machine —
every open port is a door, and you cannot lock doors you do not know
about. This scanner finds those doors on systems you own, identifies
what is behind them from the service banner, and writes a report you
can keep and compare over time.

## ✨ Features

- ⚡ **Concurrent TCP scan** — 100 worker threads by default, so a
  1–1024 scan finishes in seconds
- 📶 **UDP scan** (`--udp`) — honest `open|filtered` state when UDP
  stays silent; silence is never reported as "open"
- 🔎 **Host discovery** (`--discover`) — sweep a range or CIDR
  (max 256 hosts) and scan every live host found
- 🏷️ **Banner grabbing + version detection** — SSH, Apache, nginx,
  FTP, SMTP, MySQL, Redis and more, identified from the banner
- 📝 **Service notes** — short security note per service from a local
  `services.json`, including "this version looks old" warnings
- 🖥️ **OS guess** — from ping TTL, banners and open ports, always
  labelled a guess with its evidence and confidence
- 📊 **Reports** — terminal table + dashboard summary, plus JSON,
  CSV and clean black/white HTML report files

## 🧰 Tech Stack

- **Python 3.10+**, standard library only — nothing to install
- `socket`, `concurrent.futures`, `argparse`, `ipaddress`, `json`, `csv`

## 🗺️ Architecture

```
CLI (argparse)
  → alive check (ping TTL, TCP fallback)
  → concurrent scan_port / scan_udp_port (ThreadPoolExecutor)
  → banner grab → service/version detection → service note
  → OS guess (TTL + banners + open ports)
  → terminal table + dashboard → JSON / CSV / HTML reports
```

## 🛡️ Security Design

- Defaults to `127.0.0.1`; discovery is loopback/private only unless
  `--allow-remote` is passed explicitly
- Discovery is capped at 256 hosts per sweep
- Report values from the network are HTML-escaped before writing
- Service notes never claim a specific CVE — they only say a version
  looks old and should be checked in a real vulnerability database
- Unknown versions are reported as unknown, never guessed

## 📦 Installation

```bash
cd network-scanner
python3 --version   # must be 3.10 or newer
# nothing to pip install — standard library only
```

## ⚙️ How It Works

1. The target is resolved and the port spec (`20-100`, `22,80,443`)
   is parsed into a sorted list
2. The host is checked alive with ping, falling back to a TCP connect
3. Every port is probed concurrently: connect success = `open`,
   refused = `closed`, no reply = `filtered`
4. Open ports are banner-grabbed (with CRLF and HTTP HEAD probes for
   quiet services) and matched to a service and version
5. Results print as a table and dashboard, and are written to the
   report formats you chose

## ▶️ Usage

```bash
# Help (includes the permission warning)
python3 scanner.py --help

# Scan localhost ports 20-100
python3 scanner.py --target 127.0.0.1 --ports 20-100

# Mixed ports, UDP too, all report formats
python3 scanner.py --ports 22,80,443 --udp --format all

# Discover live hosts on your own network, then scan them
python3 scanner.py --discover 192.168.1.0/24
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--target` | `127.0.0.1` | Hostname or IP to scan |
| `--ports` | `1-1024` | `80`, `20-100`, `22,80,443`, or mixed |
| `--timeout` | `1.0` | Seconds per port |
| `--workers` | `100` | Concurrent threads |
| `--udp` | off | Also scan the same ports over UDP |
| `--discover` | — | Sweep a range/CIDR, scan live hosts |
| `--format` | `both` | `json`, `csv`, `html`, `both`, or `all` |
| `--output` | `scan_results` | Report name, extension optional |
| `--no-banner` | off | Skip banner grabbing |
| `--skip-alive-check` | off | Scan even if the host looks down |

**Demo:** run `python3 test_server.py` in one terminal (opens
localhost 9000/9001 with a banner), then
`python3 scanner.py --ports 8999-9002` in another.

## 🧪 Testing

32 tests, standard library only, localhost only:

```bash
python3 -m unittest discover -s tests -v
```

Covers port/host parsing, private-IP checks, banner detection, the
OS guess, JSON/CSV/HTML reports (including HTML escaping and the
`--output report.json` no-double-extension case), and a live scan of
a real local test server.

## 📁 Project Structure

| File | Purpose |
| --- | --- |
| `scanner.py` | The scanner — CLI, scan, detection, reports |
| `services.json` | Service security notes + outdated-version hints |
| `test_server.py` | Local demo server (localhost 9000/9001) |
| `tests/test_scanner.py` | 32-test unittest suite |
| `requirements.txt` | Documents stdlib-only |
| `LICENSE` | MIT |
| `.github/workflows/ci.yml` | CI — 32 tests + localhost smoke scan (Python 3.10 & 3.12) |

## 🚀 Future Enhancements

- SYN (half-open) scan mode
- Service fingerprinting beyond banners
- Scan diffing — compare today's report with yesterday's

## 📝 Changelog

- **v1.0.0** — First public release: concurrent TCP/UDP scanning,
  host discovery, banner/version detection, service notes, OS guess,
  JSON/CSV/HTML reports, 32 tests, CI workflow.
