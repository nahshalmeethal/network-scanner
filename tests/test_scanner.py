"""Tests for scanner.py — standard library only, localhost only.

Run from the project root:
    python3 -m unittest discover -s tests -v
"""

import json
import os
import socket
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import scanner  # noqa: E402


class TestParsePorts(unittest.TestCase):
    def test_single(self):
        self.assertEqual(scanner.parse_ports("80"), [80])

    def test_range(self):
        self.assertEqual(scanner.parse_ports("20-23"), [20, 21, 22, 23])

    def test_list_sorted_deduped(self):
        self.assertEqual(scanner.parse_ports("443,80,80,22"), [22, 80, 443])

    def test_mixed(self):
        self.assertEqual(scanner.parse_ports("20-22,80"),
                         [20, 21, 22, 80])

    def test_reversed_range_rejected(self):
        with self.assertRaises(ValueError):
            scanner.parse_ports("100-20")

    def test_out_of_range_rejected(self):
        with self.assertRaises(ValueError):
            scanner.parse_ports("0")
        with self.assertRaises(ValueError):
            scanner.parse_ports("70000")

    def test_empty_rejected(self):
        with self.assertRaises(ValueError):
            scanner.parse_ports("")


class TestParseHostRange(unittest.TestCase):
    def test_single(self):
        self.assertEqual(scanner.parse_host_range("127.0.0.1"),
                         ["127.0.0.1"])

    def test_dash_range(self):
        self.assertEqual(scanner.parse_host_range("127.0.0.1-127.0.0.3"),
                         ["127.0.0.1", "127.0.0.2", "127.0.0.3"])

    def test_cidr_hosts_only(self):
        self.assertEqual(scanner.parse_host_range("127.0.0.0/30"),
                         ["127.0.0.1", "127.0.0.2"])

    def test_reversed_rejected(self):
        with self.assertRaises(ValueError):
            scanner.parse_host_range("127.0.0.5-127.0.0.1")

    def test_too_large_rejected(self):
        with self.assertRaises(ValueError):
            scanner.parse_host_range("10.0.0.0/16")

    def test_garbage_rejected(self):
        with self.assertRaises(ValueError):
            scanner.parse_host_range("not-an-ip")


class TestPrivateCheck(unittest.TestCase):
    def test_loopback_and_private(self):
        self.assertTrue(scanner.is_loopback_or_private("127.0.0.1"))
        self.assertTrue(scanner.is_loopback_or_private("192.168.1.5"))
        self.assertTrue(scanner.is_loopback_or_private("10.0.0.9"))

    def test_public(self):
        self.assertFalse(scanner.is_loopback_or_private("8.8.8.8"))


class TestDetectServiceVersion(unittest.TestCase):
    def test_ssh_banner_wins_over_port(self):
        svc, ver = scanner.detect_service_version(
            "SSH-2.0-OpenSSH_9.6", "unknown")
        self.assertEqual(svc, "ssh")
        self.assertIn("OpenSSH", ver)

    def test_apache(self):
        self.assertEqual(
            scanner.detect_service_version("Server: Apache/2.4.52", "http"),
            ("http", "2.4.52"))

    def test_nginx(self):
        self.assertEqual(
            scanner.detect_service_version("Server: nginx/1.25.3", "http"),
            ("http", "1.25.3"))

    def test_test_server(self):
        self.assertEqual(
            scanner.detect_service_version("TestServer/1.0 hello", "unknown"),
            ("test-server", "1.0"))

    def test_empty_banner_keeps_port_service(self):
        self.assertEqual(scanner.detect_service_version("", "https"),
                         ("https", ""))

    def test_unknown_banner_never_guesses_version(self):
        svc, ver = scanner.detect_service_version("hello there", "smtp")
        self.assertEqual((svc, ver), ("smtp", ""))


class TestGuessOs(unittest.TestCase):
    def test_linux_ttl(self):
        g = scanner.guess_os(64, [], [])
        self.assertEqual(g["guess"], "Linux / Unix-like")

    def test_windows_ttl_and_ports_agree(self):
        g = scanner.guess_os(128, [], [135, 445])
        self.assertEqual(g["guess"], "Windows")
        self.assertEqual(g["confidence"], "medium")

    def test_no_signals_unknown(self):
        g = scanner.guess_os(None, [], [])
        self.assertEqual(g["guess"], "Unknown")
        self.assertEqual(g["confidence"], "low")

    def test_disagreement_is_low_confidence(self):
        g = scanner.guess_os(64, ["Microsoft-IIS"], [445])
        self.assertEqual(g["confidence"], "low")


class TestReports(unittest.TestCase):
    def _host(self, banner="TestServer/1.0"):
        host = scanner.HostResult(target="127.0.0.1",
                                  target_ip="127.0.0.1", ttl=64)
        host.results = [
            scanner.PortResult(port=9000, state="open",
                               service="test-server", banner=banner,
                               version="1.0"),
            scanner.PortResult(port=9001, state="closed",
                               service="test-server"),
        ]
        host.os_guess = scanner.guess_os(64, [banner], [9000])
        return host

    def test_payload_counts(self):
        payload = scanner.build_payload([self._host()], "single", 0.5)
        self.assertEqual(payload["hosts_scanned"], 1)
        self.assertEqual(payload["ports_scanned"], 2)
        self.assertEqual(payload["open_ports"], 1)

    def test_output_extension_not_doubled(self):
        # Regression: --output report.json must not write report.json.json
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "report.json")
            scanner.write_reports(out, "json", [self._host()], "single", 0.1)
            self.assertTrue(os.path.exists(os.path.join(tmp, "report.json")))
            self.assertFalse(
                os.path.exists(os.path.join(tmp, "report.json.json")))
            with open(os.path.join(tmp, "report.json")) as fh:
                self.assertEqual(json.load(fh)["open_ports"], 1)

    def test_all_formats_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "scan")
            scanner.write_reports(out, "all", [self._host()], "single", 0.1)
            for ext in ("json", "csv", "html"):
                self.assertTrue(os.path.exists(f"{out}.{ext}"), ext)

    def test_html_escapes_banner(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "scan")
            host = self._host(banner="<script>alert(1)</script>")
            scanner.write_reports(out, "html", [host], "single", 0.1)
            with open(f"{out}.html") as fh:
                body = fh.read()
            self.assertNotIn("<script>alert(1)</script>", body)
            self.assertIn("&lt;script&gt;", body)


class TestLiveLocalhostScan(unittest.TestCase):
    """Real sockets, 127.0.0.1 only, ephemeral ports."""

    def _serve_once(self, banner=b"TestServer/1.0 hello\r\n"):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def run():
            try:
                conn, _ = srv.accept()
                with conn:
                    conn.sendall(banner)
            except OSError:
                pass
            finally:
                srv.close()

        threading.Thread(target=run, daemon=True).start()
        return port

    def test_open_port_with_banner(self):
        port = self._serve_once()
        result = scanner.scan_port("127.0.0.1", port, timeout=2.0)
        self.assertEqual(result.state, "open")
        self.assertEqual(result.service, "test-server")
        self.assertEqual(result.version, "1.0")

    def test_closed_port(self):
        # Bind then release an ephemeral port so nothing listens there.
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        result = scanner.scan_port("127.0.0.1", port, timeout=2.0)
        self.assertEqual(result.state, "closed")

    def test_scan_ports_sorted(self):
        port = self._serve_once()
        results = scanner.scan_ports("127.0.0.1", [port], timeout=2.0,
                                     workers=4)
        self.assertEqual([r.port for r in results], [port])
        self.assertEqual(results[0].state, "open")


if __name__ == "__main__":
    unittest.main()
