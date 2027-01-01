#!/usr/bin/env python3
"""
test_server.py — Tiny local test server for the network scanner
================================================================

Opens a couple of TCP ports on localhost (127.0.0.1) and sends a
banner to every client that connects, so `scanner.py` has real
open ports to find during a demo.

This server binds ONLY to localhost. It is for local testing —
nothing here is exposed to your LAN or the internet.

Usage
-----
    python3 test_server.py                  # TCP ports 9000 and 9001,
                                            # UDP port 9002
    python3 test_server.py --ports 8000,8001
    python3 test_server.py --ports 9000-9002 --udp-ports 9003

Then, in another terminal:
    python3 scanner.py --target 127.0.0.1 --ports 8999-9002
    python3 scanner.py --target 127.0.0.1 --ports 9002 --udp

Stop with Ctrl+C.
"""

from __future__ import annotations

import argparse
import socket
import threading

DEFAULT_PORTS = (9000, 9001)
DEFAULT_UDP_PORTS = (9002,)


def serve_udp_port(port: int) -> None:
    """Listen on one localhost UDP port and answer every datagram."""
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", port))
    print(f"[+] Listening (UDP) on 127.0.0.1:{port} "
          f"(banner: TestServer-UDP/1.0 (port {port}))")
    banner = (f"TestServer-UDP/1.0 (port {port}) — hello from localhost\r\n"
              ).encode("utf-8")
    while True:
        try:
            _data, addr = server.recvfrom(2048)
        except OSError:
            return
        # Reply via a fresh CONNECTED socket: some sandboxes block
        # sendto() on an unconnected UDP socket (EPERM) while
        # connect()+send() works, so do it this way.
        try:
            reply = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                reply.connect(addr)
                reply.send(banner)
            finally:
                reply.close()
        except OSError:
            pass


def handle_client(conn: socket.socket, addr, port: int) -> None:
    """Send a banner, then close. One connection = one short reply."""
    banner = f"TestServer/1.0 (port {port}) — hello from localhost\r\n"
    try:
        conn.sendall(banner.encode("utf-8"))
        # Read (and ignore) anything the client sends, so banner
        # probes that speak first do not cause a reset.
        conn.settimeout(1.0)
        try:
            conn.recv(1024)
        except (socket.timeout, OSError):
            pass
    except OSError:
        pass
    finally:
        conn.close()


def serve_port(port: int) -> None:
    """Listen on one localhost port forever (until the process ends)."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # SO_REUSEADDR lets us restart the test server immediately.
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(5)
    print(f"[+] Listening on 127.0.0.1:{port} "
          f"(banner: TestServer/1.0 (port {port}))")
    while True:
        conn, addr = server.accept()
        threading.Thread(target=handle_client, args=(conn, addr, port),
                         daemon=True).start()


def parse_ports(spec: str) -> list[int]:
    """Parse '9000,9001' or '9000-9002' into a list of ports."""
    ports: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            start, end = (int(x) for x in part.split("-", 1))
            ports.extend(range(start, end + 1))
        elif part:
            ports.append(int(part))
    return sorted(set(ports))


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Local test server: opens TCP ports on 127.0.0.1 "
                    "so scanner.py has open ports to find.")
    parser.add_argument("--ports", default="9000,9001",
                        help="TCP port(s) to listen on, e.g. '9000,9001' or "
                             "'9000-9002' (default: 9000,9001)")
    parser.add_argument("--udp-ports", default="9002",
                        help="UDP port(s) to listen on (default: 9002); "
                             "use '' to disable the UDP listener")
    args = parser.parse_args()

    ports = parse_ports(args.ports)
    udp_ports = parse_ports(args.udp_ports) if args.udp_ports else []
    print("[*] Test server starting on localhost only (127.0.0.1).")
    print("[*] Press Ctrl+C to stop.")
    for port in ports:
        threading.Thread(target=serve_port, args=(port,),
                         daemon=True).start()
    for port in udp_ports:
        threading.Thread(target=serve_udp_port, args=(port,),
                         daemon=True).start()
    try:
        # Keep the main thread alive; the listener threads are daemons.
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\n[*] Test server stopped.")


if __name__ == "__main__":
    main()
