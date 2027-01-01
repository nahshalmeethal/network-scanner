#!/usr/bin/env python3
"""
network-scanner — Concurrent TCP/UDP Port Scanner
==================================================

Intermediate-level cybersecurity project: a fast, concurrent
TCP + UDP port scanner with host discovery, service/version
detection, best-effort OS guessing, service security notes,
and JSON / CSV / HTML reports.

WARNING — USE RESPONSIBLY
-------------------------
Scan ONLY networks and systems you own or have explicit written
permission to test. Scanning hosts you do not own / are not
authorised to test may be illegal and may violate your network's
acceptable-use policy. This tool defaults to localhost (127.0.0.1)
for exactly that reason, and host discovery refuses public IP
ranges unless --allow-remote is passed.

What it does
------------
1. Resolves the target hostname to an IP address.
2. Checks whether the host is alive (ICMP ping, with a TCP
   fallback when ping is unavailable) and reads the ping TTL.
3. Scans a port range concurrently with ThreadPoolExecutor
   (TCP connect scan, and UDP best-effort scan with --udp).
4. For each open port, grabs the service banner (up to 1024 bytes)
   with a short timeout — banners often reveal the service/version.
   Services that wait for input get a CRLF probe, and HTTP ports
   get a HEAD request as a third attempt.
5. Identifies the service and version from the banner with
   pattern matching, and looks up a short security note for it
   in services.json (a LOCAL notes file — not a live CVE lookup).
6. Guesses the operating system from the ping TTL, banner hints
   and open-port fingerprints. This is a BEST-EFFORT GUESS, not
   a fingerprint — it is labelled as such everywhere it appears.
7. Prints a table plus a dashboard-style summary to the terminal
   and writes JSON, CSV and/or HTML reports to disk.
8. With --discover, sweeps a small host range (ping sweep + TCP
   alive check) and then port-scans every live host it finds.

Usage
-----
    python3 scanner.py --target 127.0.0.1 --ports 20-100
    python3 scanner.py --target 127.0.0.1 --ports 8000,8001,8080 --format json
    python3 scanner.py --target 127.0.0.1 --ports 1-1024 --udp --format all
    python3 scanner.py --discover 127.0.0.1-127.0.0.5 --ports 22,80,443
    python3 scanner.py --target scanme.example.com --ports 1-1024 --timeout 0.5 --workers 200

Python 3.10+ — standard library only, no third-party packages.
"""

from __future__ import annotations

import argparse
import csv
import html as html_lib
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Ports scanned by default in --discover mode (a full 1-1024 sweep of
# every live host would be slow and noisy; the user can override
# with --ports).
TOP_PORTS = ("21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,"
             "1723,3306,3389,5432,5900,6379,8000,8080,8443")

# Largest host range --discover will sweep (safety + speed limit).
MAX_DISCOVERY_HOSTS = 256

# Service notes live in this file next to scanner.py. If it is
# missing or broken, the built-in fallback notes below are used.
SERVICES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "services.json")

# Fallback notes, used only when services.json cannot be loaded.
# (The full set lives in services.json.)
FALLBACK_NOTES = {
    "ftp": {"note": "FTP sends credentials in cleartext. Prefer SFTP/FTPS."},
    "http": {"note": "HTTP (cleartext). Prefer HTTPS."},
    "mysql": {"note": "MySQL exposed. Never expose it to the internet."},
    "postgresql": {"note": "PostgreSQL exposed. Never expose it to the internet."},
    "redis": {"note": "Redis has no auth by default — bind to localhost."},
    "smb": {"note": "SMB exposed. SMBv1 must be disabled."},
    "ssh": {"note": "SSH exposed. Prefer key-based auth, disable root login."},
    "telnet": {"note": "Telnet sends everything in cleartext. Use SSH instead."},
}

# A minimal DNS query (for example.com, type A) used as the UDP
# probe on port 53 — a real DNS server answers it, a silent port
# does not. Anything else gets an empty datagram.
DNS_QUERY = bytes.fromhex(
    "aaaa01000001000000000000076578616d706c6503636f6d0000010001")


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

@dataclass
class PortResult:
    """One scanned port and its outcome."""
    port: int
    state: str            # "open" | "closed" | "filtered" | "open|filtered"
    service: str          # best-guess service name (port map / banner)
    banner: str = ""      # banner text, "" when none was received
    protocol: str = "tcp"  # "tcp" | "udp"
    version: str = ""     # detected service version, "" when unknown
    note: str = ""        # short security note from services.json

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class HostResult:
    """One host: its scan results plus the OS guess."""
    target: str
    target_ip: str
    alive: bool = True
    ttl: int | None = None
    os_guess: dict | None = None
    results: list[PortResult] | None = None
    elapsed: float = 0.0

    def __post_init__(self) -> None:
        if self.results is None:
            self.results = []

    def open_ports(self) -> list[PortResult]:
        return [r for r in self.results if r.state == "open"]


# A small fallback map for the most common ports, used when the OS
# service database (socket.getservbyport) does not know a port.
COMMON_SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios-ssn", 143: "imap", 443: "https", 445: "smb",
    993: "imaps", 995: "pop3s", 1723: "pptp", 3306: "mysql",
    3389: "ms-wbt-server", 5432: "postgresql", 5900: "vnc",
    6379: "redis", 8000: "http-alt", 8080: "http-proxy", 8443: "https-alt",
    9000: "test-server", 9001: "test-server", 9002: "test-server",
}

# Human-friendly names for a few services whose /etc/services name
# is cryptic (ms-wbt-server -> RDP etc.). Only used for display.
SERVICE_ALIASES = {
    "ms-wbt-server": "rdp",
    "microsoft-ds": "smb",
    "netbios-ssn": "netbios",
}


def guess_service(port: int, protocol: str = "tcp") -> str:
    """Return a service name for a port, or 'unknown'."""
    try:
        name = socket.getservbyport(port, protocol)
        return SERVICE_ALIASES.get(name, name)
    except OSError:
        return COMMON_SERVICES.get(port, "unknown")


# ---------------------------------------------------------------------------
# Service notes (services.json)
# ---------------------------------------------------------------------------

def load_service_notes() -> dict:
    """
    Load the local service-notes file. Returns a dict of
    service name -> {"note": str, "outdated": [{match, note}]}.
    Falls back to the small built-in set if the file is missing
    or invalid — the scanner never fails just because the notes
    file is gone.
    """
    try:
        with open(SERVICES_FILE, encoding="utf-8") as fh:
            data = json.load(fh)
        services = data.get("services", {})
        if isinstance(services, dict):
            return services
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[!] Warning: could not load {SERVICES_FILE} ({exc}); "
              f"using built-in fallback notes.", file=sys.stderr)
    return FALLBACK_NOTES


SERVICE_NOTES: dict = load_service_notes()


def get_service_note(service: str, version: str = "") -> str:
    """
    Look up the short security note for a service (and version).

    - If the detected version matches an "outdated" entry, that
      note wins (e.g. "OpenSSH 7.x is old — check for known CVEs").
    - Otherwise the general note for the service is returned.
    - "" when nothing is known. Notes never claim a specific CVE:
      they only say a version looks old and should be checked in
      a real vulnerability database.
    """
    entry = SERVICE_NOTES.get(service)
    if not entry:
        return ""
    haystack = f"{service} {version}".strip()
    for old in entry.get("outdated", []):
        if old.get("match") and old["match"] in haystack:
            return old.get("note", "")
    return entry.get("note", "")


# ---------------------------------------------------------------------------
# Service / version detection from banners
# ---------------------------------------------------------------------------

# (regex, service it proves, version group). Checked in order;
# the first match wins. The version group is group(1) unless the
# pattern captures the whole product string (group 0 via "full").
VERSION_PATTERNS: list[tuple[str, str, str]] = [
    (r"SSH-[\d.]+-([^\s\r\n]+)", "ssh", "group"),
    (r"Apache/([\d.]+)", "http", "group"),
    (r"nginx/([\d.]+)", "http", "group"),
    (r"Microsoft-IIS/([\d.]+)", "http", "group"),
    (r"vsFTPd ([\d.]+)", "ftp", "group"),
    (r"ProFTPD ([\d.]+)", "ftp", "group"),
    (r"TestServer/([\d.]+)", "test-server", "group"),
    (r"TestServer-UDP/([\d.]+)", "test-server", "group"),
    (r"Exim ([\d.]+)", "smtp", "group"),
    (r"Postfix", "smtp", "name"),
    (r"([\d.]+)-MariaDB", "mysql", "group"),
    (r"mysql_native_password", "mysql", "name"),
    (r"redis_version:([\d.]+)", "redis", "group"),
    (r"OpenSSH_([\d.]+[a-z]?\d*)", "ssh", "group"),
    (r"Dropbear SSH ([\d.]+)", "ssh", "group"),
    (r"Pure-FTPd", "ftp", "name"),
    (r"(\d+\.\d+\.\d+)", "generic", "group"),  # last resort: any version
]

# Generic "Product/x.y" fallback, e.g. "MyServer/2.1" or "FooBar 1.2.3".
GENERIC_PRODUCT_RE = re.compile(r"([A-Za-z][\w.+-]{1,30})[/ ](\d[\d.]*)")


def detect_service_version(banner: str, port_service: str) -> tuple[str, str]:
    """
    Identify (service, version) from a banner.

    The banner wins over the port number when it clearly names a
    product (an SSH banner on port 8022 is still SSH). When no
    pattern matches, the port-based service is kept and the
    version stays empty — an unknown version is reported as
    unknown, never guessed.
    """
    if not banner:
        return port_service, ""
    for pattern, service, kind in VERSION_PATTERNS:
        match = re.search(pattern, banner)
        if not match:
            continue
        if service == "generic":
            # "1.2.3" alone proves nothing about the product name.
            return port_service, match.group(1)
        if kind == "group":
            return service, match.group(1)
        return service, ""  # matched the product name, no version
    generic = GENERIC_PRODUCT_RE.search(banner)
    if generic:
        return port_service, f"{generic.group(1)}/{generic.group(2)}"
    return port_service, ""


# ---------------------------------------------------------------------------
# Port-range and host-range parsing
# ---------------------------------------------------------------------------

def parse_ports(spec: str) -> list[int]:
    """
    Parse a port specification into a sorted, deduplicated list.

    Accepted forms:
        "80"            -> [80]
        "20-100"        -> [20, 21, ..., 100]
        "22,80,443"     -> [22, 80, 443]
        "20-25,80,443"  -> [20, 21, 22, 23, 24, 25, 80, 443]

    Raises ValueError on malformed input or out-of-range ports.
    """
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start > end:
                raise ValueError(f"invalid range '{part}': start > end")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    for port in ports:
        if not 1 <= port <= 65535:
            raise ValueError(f"port {port} out of range (1-65535)")
    if not ports:
        raise ValueError("no ports specified")
    return sorted(ports)


def parse_host_range(spec: str) -> list[str]:
    """
    Parse a host-range specification into a list of IP strings.

    Accepted forms:
        "127.0.0.1"              -> ["127.0.0.1"]
        "127.0.0.1-127.0.0.5"    -> ["127.0.0.1", ..., "127.0.0.5"]
        "127.0.0.0/30"           -> ["127.0.0.1", "127.0.0.2"] (hosts only)

    Raises ValueError on malformed input or ranges larger than
    MAX_DISCOVERY_HOSTS addresses.
    """
    spec = spec.strip()
    hosts: list[str] = []
    if "/" in spec:
        try:
            network = ipaddress.ip_network(spec, strict=False)
        except ValueError as exc:
            raise ValueError(f"invalid CIDR '{spec}': {exc}") from exc
        hosts = [str(ip) for ip in network.hosts()]
    elif "-" in spec:
        start_s, end_s = spec.split("-", 1)
        try:
            start = ipaddress.ip_address(start_s.strip())
            end = ipaddress.ip_address(end_s.strip())
        except ValueError as exc:
            raise ValueError(f"invalid range '{spec}': {exc}") from exc
        if int(end) < int(start):
            raise ValueError(f"invalid range '{spec}': start > end")
        hosts = [str(ipaddress.ip_address(n))
                 for n in range(int(start), int(end) + 1)]
    else:
        try:
            hosts = [str(ipaddress.ip_address(spec))]
        except ValueError as exc:
            raise ValueError(f"invalid host '{spec}': {exc}") from exc
    if not hosts:
        raise ValueError(f"no hosts in range '{spec}'")
    if len(hosts) > MAX_DISCOVERY_HOSTS:
        raise ValueError(
            f"range '{spec}' has {len(hosts)} hosts, over the limit of "
            f"{MAX_DISCOVERY_HOSTS} — sweep a smaller range")
    return hosts


def is_loopback_or_private(ip: str) -> bool:
    """True for loopback (127.x) and RFC1918 private addresses."""
    addr = ipaddress.ip_address(ip)
    return addr.is_loopback or addr.is_private


# ---------------------------------------------------------------------------
# Live-host check + TTL (used for the alive check and the OS guess)
# ---------------------------------------------------------------------------

def get_ttl(host: str, timeout: float = 2.0) -> int | None:
    """
    Ping once and return the TTL from the reply, or None if the
    host does not answer ping. TTL is the raw ingredient of the
    OS guess (Linux/Unix defaults to 64, Windows to 128,
    network gear often to 255) — it is a hint, not proof.
    """
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", str(max(1, int(timeout))), host],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=timeout + 2, text=True,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None
    match = re.search(r"ttl=(\d+)", result.stdout)
    return int(match.group(1)) if match else None


def tcp_alive(host: str, timeout: float = 2.0) -> bool:
    """
    TCP fallback for the alive check: a refused connection still
    proves the host exists, only a silent timeout suggests the
    host is down/filtered.
    """
    for probe_port in (80, 443, 22):
        try:
            with socket.create_connection((host, probe_port), timeout=timeout):
                return True
        except ConnectionRefusedError:
            return True
        except (socket.timeout, OSError):
            continue
    return False


def is_host_alive(host: str, timeout: float = 2.0) -> bool:
    """
    Check whether a host responds, preferring ICMP ping.

    Returns True if ping succeeds. If the `ping` binary is missing
    (or ping is blocked), falls back to a TCP connect attempt on a
    handful of common ports.
    """
    if get_ttl(host, timeout) is not None:
        return True
    return tcp_alive(host, timeout)


# ---------------------------------------------------------------------------
# OS guessing (best-effort — always labelled a guess)
# ---------------------------------------------------------------------------

def guess_os(ttl: int | None, banners: list[str],
             open_ports: list[int]) -> dict:
    """
    Best-effort OS guess from three weak signals:

    1. Ping TTL — Linux/Unix ~64, Windows ~128, network gear ~255.
       (Each hop decrements TTL, so a nearby value is what matters.)
    2. Banner keywords — "Microsoft"/"Windows", "Ubuntu"/"Debian",
       "Cisco", etc.
    3. Open-port fingerprint — 135/139/445 together smells like
       Windows; 22 + 111 smells like Unix.

    Returns {"guess", "confidence" ("low"/"medium"/"high"),
    "evidence": [...]}. Confidence never exceeds "medium" from TTL
    alone and is dropped to "low" when the signals disagree.
    Callers must present this as a guess, never as a fact.
    """
    evidence: list[str] = []
    ttl_guess: str | None = None
    if ttl is not None:
        if ttl <= 64:
            ttl_guess = "Linux / Unix-like"
            evidence.append(f"ping TTL={ttl} (Linux/Unix default is 64)")
        elif ttl <= 128:
            ttl_guess = "Windows"
            evidence.append(f"ping TTL={ttl} (Windows default is 128)")
        else:
            ttl_guess = "Network device / router"
            evidence.append(f"ping TTL={ttl} (network gear often uses 255)")

    banner_text = " ".join(banners).lower()
    banner_guess: str | None = None
    if "microsoft" in banner_text or "windows" in banner_text:
        banner_guess = "Windows"
        evidence.append("banner mentions Microsoft/Windows")
    elif any(w in banner_text for w in ("ubuntu", "debian", "centos",
                                        "red hat", "linux", "openssh")):
        banner_guess = "Linux / Unix-like"
        evidence.append("banner mentions a Linux distribution/OpenSSH")
    elif "cisco" in banner_text:
        banner_guess = "Network device / router"
        evidence.append("banner mentions Cisco")

    port_guess: str | None = None
    port_set = set(open_ports)
    if {135, 139, 445} & port_set:
        port_guess = "Windows"
        evidence.append("Windows-style ports open (135/139/445)")
    elif 22 in port_set or 111 in port_set:
        port_guess = "Linux / Unix-like"
        evidence.append("Unix-style ports open (22/111)")

    guesses = [g for g in (ttl_guess, banner_guess, port_guess) if g]
    if not guesses:
        return {"guess": "Unknown", "confidence": "low",
                "evidence": ["no TTL, banner or port hints available"]}
    # Majority vote; a disagreement means we cannot trust any signal.
    guess = max(set(guesses), key=guesses.count)
    agreeing = guesses.count(guess)
    if len(set(guesses)) > 1:
        confidence = "low"
        evidence.append("signals disagree — guess is unreliable")
    elif agreeing >= 2:
        confidence = "medium"
    else:
        confidence = "low"
    return {"guess": guess, "confidence": confidence, "evidence": evidence}


# ---------------------------------------------------------------------------
# Host discovery (ping sweep + TCP alive check)
# ---------------------------------------------------------------------------

def probe_host(ip: str, timeout: float = 2.0) -> HostResult:
    """Ping-sweep one host; fall back to a TCP alive check."""
    ttl = get_ttl(ip, timeout)
    alive = ttl is not None or tcp_alive(ip, timeout)
    return HostResult(target=ip, target_ip=ip, alive=alive, ttl=ttl)


def discover_hosts(hosts: list[str], timeout: float = 2.0,
                   workers: int = 50) -> list[HostResult]:
    """Sweep a list of IPs concurrently; return results in IP order."""
    results: list[HostResult] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(probe_host, ip, timeout): ip for ip in hosts}
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results, key=lambda h: int(ipaddress.ip_address(h.target_ip)))


# ---------------------------------------------------------------------------
# Scanning — one port at a time (run concurrently by the caller)
# ---------------------------------------------------------------------------

HTTP_PORTS = {80, 8000, 8080, 8888, 8443, 8008, 9000, 9001}


def grab_banner(sock: socket.socket, port: int, service: str,
                timeout: float) -> str:
    """
    Read a banner from an open TCP port, in up to three attempts:

    1. Read immediately — many services (SSH, FTP, SMTP) greet first.
    2. Send a bare CRLF — some services wait for input before speaking.
    3. On HTTP-ish ports, send a HEAD request and read the headers
       (this is where "Server: Apache/2.4.52" usually shows up).

    Returns "" when the service stays silent — an empty banner does
    not mean "no service", only that it did not volunteer one.
    """
    sock.settimeout(timeout)
    try:
        data = sock.recv(1024)
        if data:
            return data.decode("utf-8", errors="replace").strip()
    except (socket.timeout, OSError):
        pass
    try:
        sock.sendall(b"\r\n")
        data = sock.recv(1024)
        if data:
            return data.decode("utf-8", errors="replace").strip()
    except (socket.timeout, OSError):
        pass
    if port in HTTP_PORTS or service in ("http", "http-alt", "http-proxy"):
        try:
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
            data = sock.recv(1024)
            if data:
                return data.decode("utf-8", errors="replace").strip()
        except (socket.timeout, OSError):
            pass
    return ""


def finish_tcp_result(port: int, service: str, banner: str) -> PortResult:
    """Apply service/version detection + the notes lookup to a result."""
    service, version = detect_service_version(banner, service)
    return PortResult(port=port, state="open", service=service,
                      banner=banner, protocol="tcp", version=version,
                      note=get_service_note(service, version))


def scan_port(target_ip: str, port: int, timeout: float,
              grab_banner_flag: bool = True) -> PortResult:
    """
    Probe a single TCP port.

    - connect_ex() returns 0 on success (open), ECONNREFUSED on a
      closed port, and anything else (usually a timeout) is treated
      as filtered.
    - On an open port, try to grab the banner, then identify the
      service/version from it and attach the matching note.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        rc = sock.connect_ex((target_ip, port))
        if rc != 0:
            # 111 = ECONNREFUSED (closed). Anything else on a connect
            # is most often a timeout / no reply -> filtered.
            state = "closed" if rc == 111 else "filtered"
            return PortResult(port=port, state=state,
                              service=guess_service(port), protocol="tcp")

        banner = ""
        if grab_banner_flag:
            banner = grab_banner(sock, port, guess_service(port), timeout)
        return finish_tcp_result(port, guess_service(port), banner)
    finally:
        sock.close()


def scan_ports(target_ip: str, ports: list[int], timeout: float,
               workers: int, grab_banner_flag: bool = True) -> list[PortResult]:
    """Scan all TCP ports concurrently and return results in port order."""
    results: list[PortResult] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(scan_port, target_ip, p, timeout, grab_banner_flag): p
            for p in ports
        }
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results, key=lambda r: r.port)


def scan_udp_port(target_ip: str, port: int, timeout: float) -> PortResult:
    """
    Probe a single UDP port (best-effort).

    A UDP socket is connected first, so an ICMP "port unreachable"
    reply surfaces as ConnectionRefusedError -> "closed". A reply
    datagram -> "open" (with the reply as the banner). No reply
    within the timeout -> "open|filtered": UDP has no handshake,
    so silence can mean an open port that ignores the probe, a
    filtered port, or a dropped packet. That state is honest
    about its uncertainty — it is NOT the same as "open".
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.connect((target_ip, port))
        # Port 53 gets a real DNS query; anything else gets an
        # empty datagram (many UDP services answer those).
        sock.send(DNS_QUERY if port == 53 else b"")
        try:
            data = sock.recv(2048)
        except ConnectionRefusedError:
            return PortResult(port=port, state="closed",
                              service=guess_service(port, "udp"),
                              protocol="udp")
        except socket.timeout:
            return PortResult(port=port, state="open|filtered",
                              service=guess_service(port, "udp"),
                              protocol="udp")
        banner = data.decode("utf-8", errors="replace").strip()
        service, version = detect_service_version(banner,
                                                  guess_service(port, "udp"))
        return PortResult(port=port, state="open", service=service,
                          banner=banner, protocol="udp", version=version,
                          note=get_service_note(service, version))
    except OSError:
        return PortResult(port=port, state="filtered",
                          service=guess_service(port, "udp"), protocol="udp")
    finally:
        sock.close()


def scan_udp_ports(target_ip: str, ports: list[int], timeout: float,
                   workers: int) -> list[PortResult]:
    """Scan all UDP ports concurrently; return results in port order."""
    results: list[PortResult] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(scan_udp_port, target_ip, p, timeout): p
            for p in ports
        }
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results, key=lambda r: r.port)


# ---------------------------------------------------------------------------
# Reporting — terminal
# ---------------------------------------------------------------------------

def print_report(host: HostResult) -> None:
    """Print a human-readable table of open ports to the terminal."""
    results = host.results
    open_ports = [r for r in results if r.state == "open"]
    print()
    print(f"Scan report for {host.target} ({host.target_ip})")
    print(f"Scanned {len(results)} port(s) in {host.elapsed:.2f}s — "
          f"{len(open_ports)} open")
    print("-" * 88)
    if not open_ports:
        print("No open ports found.")
        return
    print(f"{'PORT':<10} {'STATE':<13} {'SERVICE':<16} {'VERSION':<18} BANNER")
    print("-" * 88)
    for r in open_ports:
        banner = r.banner.replace("\n", " ")[:50] if r.banner else "-"
        print(f"{r.port}/{r.protocol:<6} {r.state:<13} {r.service:<16} "
              f"{(r.version or '-'): <18} {banner}")
    print("-" * 88)


def print_dashboard(hosts: list[HostResult], total_elapsed: float,
                    mode: str) -> None:
    """
    Print a dashboard-style summary: counts per state, services
    found, OS guesses and any service notes worth a look. This is
    the at-a-glance view; the tables above it hold the detail.
    """
    all_results = [r for h in hosts for r in h.results]
    open_ports = [r for r in all_results if r.state == "open"]
    closed = sum(1 for r in all_results if r.state == "closed")
    filtered = sum(1 for r in all_results if r.state == "filtered")
    uncertain = sum(1 for r in all_results if r.state == "open|filtered")
    noted = [r for r in open_ports if r.note]
    services = sorted({f"{r.service} ({r.port}/{r.protocol})"
                       for r in open_ports})

    print()
    print("=" * 88)
    print("DASHBOARD SUMMARY")
    print("=" * 88)
    print(f"  Mode            : {mode}")
    print(f"  Hosts scanned   : {len(hosts)}  "
          f"(alive: {sum(1 for h in hosts if h.alive)})")
    print(f"  Total duration  : {total_elapsed:.2f}s")
    print(f"  Ports probed    : {len(all_results)}  |  "
          f"open: {len(open_ports)}  |  closed: {closed}  |  "
          f"filtered: {filtered}  |  open|filtered (UDP): {uncertain}")
    print(f"  Services found  : {', '.join(services) if services else '-'}")
    for h in hosts:
        if h.os_guess:
            og = h.os_guess
            print(f"  OS guess {h.target_ip:<15}: {og['guess']} "
                  f"(confidence: {og['confidence']} — best-effort guess)")
            for line in og["evidence"]:
                print(f"      - {line}")
    if noted:
        print(f"  Service notes   : {len(noted)} open port(s) with a note")
        for r in noted:
            print(f"      - {r.port}/{r.protocol} {r.service} "
                  f"{r.version}: {r.note}")
    else:
        print("  Service notes   : none")
    if uncertain:
        print("  Note            : 'open|filtered' UDP ports are "
              "unconfirmed — UDP has no handshake, so silence is "
              "not proof a port is open.")
    print("=" * 88)


# ---------------------------------------------------------------------------
# Reporting — JSON / CSV / HTML files
# ---------------------------------------------------------------------------

def build_payload(hosts: list[HostResult], mode: str,
                  total_elapsed: float) -> dict:
    """Build the shared report payload used by JSON and HTML."""
    all_results = [r for h in hosts for r in h.results]
    return {
        "mode": mode,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "scan_duration_seconds": round(total_elapsed, 2),
        "hosts_scanned": len(hosts),
        "hosts_alive": sum(1 for h in hosts if h.alive),
        "ports_scanned": len(all_results),
        "open_ports": sum(1 for r in all_results if r.state == "open"),
        "hosts": [
            {
                "target": h.target,
                "target_ip": h.target_ip,
                "alive": h.alive,
                "ttl": h.ttl,
                "os_guess": h.os_guess,
                "scan_duration_seconds": round(h.elapsed, 2),
                "results": [r.to_dict() for r in h.results],
            }
            for h in hosts
        ],
    }


def write_json(path: str, payload: dict) -> None:
    """Write the full result set as JSON."""
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    print(f"[+] JSON report written to {path}")


def write_csv(path: str, hosts: list[HostResult]) -> None:
    """Write the full result set as CSV (one row per port)."""
    fieldnames = ["host", "port", "protocol", "state", "service",
                  "version", "banner", "note"]
    with open(path, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for h in hosts:
            for r in h.results:
                writer.writerow({
                    "host": h.target_ip, "port": r.port,
                    "protocol": r.protocol, "state": r.state,
                    "service": r.service, "version": r.version,
                    "banner": r.banner, "note": r.note,
                })
    print(f"[+] CSV report written to {path}")


HTML_CSS = """
body { font-family: -apple-system, "Segoe UI", Arial, sans-serif;
       background: #ffffff; color: #111111; margin: 2em auto;
       max-width: 960px; padding: 0 1em; }
h1 { font-size: 1.6em; border-bottom: 3px solid #111; padding-bottom: .3em; }
h2 { font-size: 1.2em; margin-top: 2em; border-bottom: 1px solid #111;
     padding-bottom: .2em; }
table { border-collapse: collapse; width: 100%; margin: .8em 0; }
th, td { border: 1px solid #111; padding: .4em .6em; text-align: left;
         font-size: .9em; vertical-align: top; }
th { background: #111; color: #fff; }
tr:nth-child(even) td { background: #f2f2f2; }
code { background: #f2f2f2; padding: 0 .3em; }
.meta { color: #444; }
.note { background: #f2f2f2; border-left: 4px solid #111;
        padding: .6em .8em; margin: 1em 0; }
.warn { border: 2px solid #111; padding: .8em; margin: 1em 0; }
footer { margin-top: 2em; color: #666; font-size: .85em; }
"""


def write_html(path: str, payload: dict) -> None:
    """
    Write a clean, minimal black/white HTML report — no bright
    colours, just black text, white background and plain tables.
    Safe-escapes every value that came from the network.
    """
    esc = html_lib.escape

    def row(r: dict) -> str:
        return ("<tr><td>{port}/{proto}</td><td>{state}</td>"
                "<td>{service}</td><td>{version}</td>"
                "<td>{banner}</td><td>{note}</td></tr>").format(
            port=r["port"], proto=esc(r["protocol"]),
            state=esc(r["state"]), service=esc(r["service"]),
            version=esc(r["version"] or "-"),
            banner=esc(r["banner"] or "-"),
            note=esc(r["note"] or "-"))

    parts = [
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        "<title>Network Scan Report</title>",
        f"<style>{HTML_CSS}</style></head><body>",
        "<h1>Network Scan Report</h1>",
        f"<p class=\"meta\">Scanned at {esc(payload['scanned_at'])} &middot; "
        f"mode: {esc(payload['mode'])} &middot; duration: "
        f"{payload['scan_duration_seconds']}s</p>",
        "<table><tr><th>Hosts scanned</th><th>Hosts alive</th>"
        "<th>Ports scanned</th><th>Open ports</th></tr>",
        f"<tr><td>{payload['hosts_scanned']}</td>"
        f"<td>{payload['hosts_alive']}</td>"
        f"<td>{payload['ports_scanned']}</td>"
        f"<td>{payload['open_ports']}</td></tr></table>",
        "<div class=\"warn\"><strong>Authorised use only.</strong> "
        "Scan only systems you own or have explicit permission to test. "
        "Service notes come from a local notes file, not a live CVE "
        "database — an 'outdated version' note means 'check this "
        "version in a real vulnerability database', not 'this exact "
        "CVE applies'. OS guesses are best-effort (TTL / banner / "
        "open ports) and are labelled as guesses.</div>",
    ]
    for host in payload["hosts"]:
        og = host["os_guess"] or {}
        parts.append(
            f"<h2>{esc(host['target'])} ({esc(host['target_ip'])})</h2>")
        parts.append(
            f"<p class=\"meta\">Alive: {'yes' if host['alive'] else 'no'}"
            f" &middot; TTL: {host['ttl'] if host['ttl'] is not None else '-'}"
            f" &middot; OS guess: {esc(og.get('guess', 'Unknown'))} "
            f"(confidence: {esc(og.get('confidence', 'low'))} — "
            f"best-effort guess) &middot; "
            f"scan took {host['scan_duration_seconds']}s</p>")
        if og.get("evidence"):
            parts.append("<p class=\"meta\">Evidence: "
                         + "; ".join(esc(e) for e in og["evidence"])
                         + "</p>")
        open_rows = [r for r in host["results"] if r["state"] == "open"]
        parts.append(f"<p>{len(open_rows)} open port(s) out of "
                     f"{len(host['results'])} scanned.</p>")
        if open_rows:
            parts.append(
                "<table><tr><th>Port</th><th>State</th><th>Service</th>"
                "<th>Version</th><th>Banner</th><th>Note</th></tr>")
            parts.extend(row(r) for r in open_rows)
            parts.append("</table>")
        notes = [r for r in open_rows if r["note"]]
        if notes:
            parts.append("<div class=\"note\"><strong>Service notes:"
                         "</strong><ul>")
            parts.extend(
                f"<li><code>{r['port']}/{esc(r['protocol'])} "
                f"{esc(r['service'])} {esc(r['version'])}</code> — "
                f"{esc(r['note'])}</li>" for r in notes)
            parts.append("</ul></div>")
    parts.append("<footer>Generated by network-scanner (Python standard "
                 "library only).</footer></body></html>")

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(parts))
    print(f"[+] HTML report written to {path}")


def write_reports(output: str, fmt: str, hosts: list[HostResult],
                  mode: str, total_elapsed: float) -> None:
    """Write whichever report formats were requested."""
    # Accept "report" and "report.json" alike — never write "report.json.json".
    for ext in (".json", ".csv", ".html"):
        if output.lower().endswith(ext):
            output = output[: -len(ext)]
            break
    payload = build_payload(hosts, mode, total_elapsed)
    if fmt in ("json", "both", "all"):
        write_json(f"{output}.json", payload)
    if fmt in ("csv", "both", "all"):
        write_csv(f"{output}.csv", hosts)
    if fmt in ("html", "all"):
        write_html(f"{output}.html", payload)


# ---------------------------------------------------------------------------
# Scanning one host (TCP + optional UDP, then the OS guess)
# ---------------------------------------------------------------------------

def scan_host(host: HostResult, ports: list[int], timeout: float,
              workers: int, grab_banner_flag: bool, udp: bool) -> HostResult:
    """Run the full scan for one host and attach its OS guess."""
    started = time.monotonic()
    results = scan_ports(host.target_ip, ports, timeout, workers,
                         grab_banner_flag)
    if udp:
        results.extend(scan_udp_ports(host.target_ip, ports, timeout,
                                      workers))
        results.sort(key=lambda r: (r.port, r.protocol))
    host.results = results
    host.elapsed = time.monotonic() - started
    banners = [r.banner for r in results if r.banner]
    open_ports = [r.port for r in results if r.state == "open"]
    host.os_guess = guess_os(host.ttl, banners, open_ports)
    return host


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Concurrent TCP/UDP port scanner with host discovery, "
                    "service/version detection, OS guessing and JSON/CSV/HTML "
                    "reports.",
        epilog=(
            "WARNING: scan ONLY networks and systems you own or have "
            "explicit permission to test. Unauthorised scanning may be "
            "illegal. This tool defaults to localhost (127.0.0.1), and "
            "host discovery refuses public IP ranges unless "
            "--allow-remote is passed."
        ),
    )
    parser.add_argument("--target", default="127.0.0.1",
                        help="target hostname or IP address "
                             "(default: 127.0.0.1)")
    parser.add_argument("--ports", default="1-1024",
                        help="port(s) to scan: '80', '20-100' or "
                             "'22,80,443' (default: 1-1024; in --discover "
                             "mode the default is the top-ports list)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="per-port connect/banner timeout in seconds "
                             "(default: 1.0)")
    parser.add_argument("--workers", type=int, default=100,
                        help="concurrent worker threads (default: 100)")
    parser.add_argument("--no-banner", action="store_true",
                        help="skip banner grabbing (faster, less info)")
    parser.add_argument("--skip-alive-check", action="store_true",
                        help="skip the live-host check and scan anyway")
    parser.add_argument("--udp", action="store_true",
                        help="also scan the same ports over UDP "
                             "(best-effort: no reply is reported as "
                             "'open|filtered', not 'open')")
    parser.add_argument("--discover",
                        help="host-discovery mode: sweep a range and "
                             "port-scan every live host found, e.g. "
                             "'127.0.0.1-127.0.0.5' or '127.0.0.0/30' "
                             "(max 256 hosts; loopback/private only "
                             "unless --allow-remote)")
    parser.add_argument("--discover-only", action="store_true",
                        help="with --discover, only list live hosts "
                             "without port-scanning them")
    parser.add_argument("--allow-remote", action="store_true",
                        help="allow --discover over public IP ranges "
                             "(only use on networks you own or have "
                             "permission to test)")
    parser.add_argument("--format",
                        choices=["json", "csv", "html", "both", "all"],
                        default="both",
                        help="report format to write: json, csv, html, "
                             "both (= json+csv) or all (= json+csv+html) "
                             "(default: both)")
    parser.add_argument("--output", default=None,
                        help="output filename without extension "
                             "(default: scan_results, or "
                             "discovery_results in --discover mode)")
    return parser


def run_single_target(args, ports: list[int]) -> int:
    """The original single-target scan path (all old flags work)."""
    print("WARNING: scan ONLY systems you own or have permission to test.")
    print(f"Target: {args.target}")

    # Resolve the hostname first — a bad name is a fast, clear error.
    try:
        target_ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"[!] Error: could not resolve hostname '{args.target}'",
              file=sys.stderr)
        return 2

    host = HostResult(target=args.target, target_ip=target_ip)
    if not args.skip_alive_check:
        print(f"[*] Checking if {args.target} ({target_ip}) is alive ...")
        host.ttl = get_ttl(args.target, timeout=2.0)
        host.alive = host.ttl is not None or tcp_alive(args.target, 2.0)
        if not host.alive:
            print(f"[!] Host {args.target} appears down or unreachable. "
                  f"Use --skip-alive-check to scan anyway.", file=sys.stderr)
            return 1
        print(f"[+] Host is alive."
              + (f" (TTL={host.ttl})" if host.ttl is not None else ""))

    print(f"[*] Scanning {len(ports)} port(s) on {target_ip} "
          f"with {args.workers} workers"
          + (" (TCP + UDP)" if args.udp else " (TCP)") + " ...")
    started = time.monotonic()
    scan_host(host, ports, args.timeout, args.workers,
              grab_banner_flag=not args.no_banner, udp=args.udp)
    total_elapsed = time.monotonic() - started

    print_report(host)
    print_dashboard([host], total_elapsed, mode="single-target scan")
    output = args.output or "scan_results"
    write_reports(output, args.format, [host], "single-target",
                  total_elapsed)
    return 0


def run_discovery(args, ports: list[int]) -> int:
    """Host-discovery mode: sweep a range, then scan the live hosts."""
    print("WARNING: scan ONLY systems you own or have permission to test.")
    try:
        hosts = parse_host_range(args.discover)
    except ValueError as exc:
        print(f"[!] Error: invalid --discover value: {exc}", file=sys.stderr)
        return 2

    if not args.allow_remote:
        public = [ip for ip in hosts if not is_loopback_or_private(ip)]
        if public:
            print(f"[!] Error: --discover range includes public IP(s) "
                  f"(e.g. {public[0]}). Discovery is limited to loopback "
                  f"and private ranges unless --allow-remote is passed.",
                  file=sys.stderr)
            return 2

    print(f"[*] Discovering hosts in {args.discover} "
          f"({len(hosts)} address(es)) ...")
    started = time.monotonic()
    swept = discover_hosts(hosts, timeout=args.timeout,
                           workers=args.workers)
    live = [h for h in swept if h.alive]
    print(f"[+] {len(live)} live host(s) found "
          f"({len(swept) - len(live)} down/filtered).")
    for h in live:
        ttl_txt = f"TTL={h.ttl}" if h.ttl is not None else "TCP alive"
        print(f"    - {h.target_ip} ({ttl_txt})")

    if args.discover_only:
        total_elapsed = time.monotonic() - started
        for h in live:
            h.os_guess = guess_os(h.ttl, [], [])
        print_dashboard(live, total_elapsed, mode="host discovery only")
        output = args.output or "discovery_results"
        write_reports(output, args.format, live, "discovery-only",
                      total_elapsed)
        return 0

    print(f"[*] Port-scanning {len(live)} live host(s): "
          f"{len(ports)} port(s) each"
          + (" (TCP + UDP)" if args.udp else " (TCP)") + " ...")
    for h in live:
        scan_host(h, ports, args.timeout, args.workers,
                  grab_banner_flag=not args.no_banner, udp=args.udp)
        print_report(h)
    total_elapsed = time.monotonic() - started
    print_dashboard(live, total_elapsed, mode="host discovery + port scan")
    output = args.output or "discovery_results"
    write_reports(output, args.format, live, "discovery", total_elapsed)
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    # Parse/validate the port list before doing any network I/O.
    # In --discover mode the default is the top-ports list instead
    # of 1-1024 (a full sweep of every live host would be slow).
    ports_spec = args.ports
    if args.discover and args.ports == "1-1024":
        ports_spec = TOP_PORTS
    try:
        ports = parse_ports(ports_spec)
    except ValueError as exc:
        print(f"[!] Error: invalid --ports value: {exc}", file=sys.stderr)
        return 2

    if args.discover:
        return run_discovery(args, ports)
    return run_single_target(args, ports)


if __name__ == "__main__":
    raise SystemExit(main())
