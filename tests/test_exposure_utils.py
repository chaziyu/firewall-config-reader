import socket
import unittest

from utils.exposure import (
    bare_ip,
    build_exposure_targets,
    clean_interface_name,
    extract_public_ips,
    is_public_ip,
    probe_exposure_targets,
)


class _FakeConn:
    def __init__(self, banner: bytes = b""):
        self._banner = banner
        self.closed = False
        self.timeout = None

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def recv(self, _n: int) -> bytes:
        return self._banner

    def close(self) -> None:
        self.closed = True


class ExposureUtilsTests(unittest.TestCase):
    def test_bare_ip_and_clean_name(self):
        self.assertEqual(bare_ip("203.0.113.10/24"), "203.0.113.10")
        self.assertEqual(bare_ip("203.0.113.10 255.255.255.0"), "203.0.113.10")
        self.assertEqual(bare_ip("203.0.113.10:8443"), "203.0.113.10")
        self.assertEqual(bare_ip("2001:db8::1/64"), "2001:db8::1")
        self.assertEqual(clean_interface_name("  \u2517 wan1 "), "wan1")

    def test_is_public_ip_filters_private_cgnat_and_special(self):
        self.assertFalse(is_public_ip(None))
        self.assertFalse(is_public_ip("dhcp"))
        self.assertFalse(is_public_ip("10.0.0.1/24"))
        self.assertFalse(is_public_ip("172.16.5.1 255.255.255.0"))
        self.assertFalse(is_public_ip("192.168.1.1"))
        self.assertFalse(is_public_ip("100.64.10.2/30"))
        self.assertFalse(is_public_ip("127.0.0.1"))
        self.assertFalse(is_public_ip("169.254.1.1"))
        self.assertFalse(is_public_ip("0.0.0.0"))
        # 198.51.100.0/24 is TEST-NET-2 (reserved in Python ipaddress: is_global=False),
        # so test real routable public space like 8.8.8.8 / 1.1.1.1 and 2606:4700::1111.
        self.assertTrue(is_public_ip("8.8.8.8/32"))
        self.assertTrue(is_public_ip("1.1.1.1 255.255.255.252"))
        self.assertTrue(is_public_ip("2606:4700:4700::1111/64"))

    def test_extract_public_ips_and_build_targets(self):
        ips = extract_public_ips("10.0.0.1/24, 8.8.8.8/32, 1.1.1.1/30")
        self.assertEqual(ips, ["8.8.8.8/32", "1.1.1.1/30"])
        targets = build_exposure_targets(ips, ["HTTPS", "SSH"], {"HTTPS": 8443, "SSH": 22})
        self.assertEqual(
            targets,
            [
                {"ip": "8.8.8.8", "port": 8443, "protocol": "HTTPS"},
                {"ip": "8.8.8.8", "port": 22, "protocol": "SSH"},
                {"ip": "1.1.1.1", "port": 8443, "protocol": "HTTPS"},
                {"ip": "1.1.1.1", "port": 22, "protocol": "SSH"},
            ],
        )

    def test_probe_exposure_targets_uses_connect_fn_without_network(self):
        findings = [
            {
                "interface": "wan1",
                "severity": "critical",
                "restricted": False,
                "targets": [
                    {"ip": "8.8.8.8", "port": 22, "protocol": "SSH"},
                    {"ip": "8.8.8.8", "port": 80, "protocol": "HTTP"},
                    {"ip": "1.1.1.1", "port": 443, "protocol": "HTTPS"},
                    {"ip": "10.0.0.1", "port": 22, "protocol": "SSH"},
                ],
            }
        ]

        def fake_connect(addr, _timeout):
            ip, port = addr
            if (ip, port) == ("8.8.8.8", 22):
                return _FakeConn(b"SSH-2.0-OpenSSH_9.0\r\n")
            if (ip, port) == ("8.8.8.8", 80):
                raise ConnectionRefusedError("refused")
            raise socket.timeout("timed out")

        res = probe_exposure_targets(findings, timeout=1.0, connect_fn=fake_connect)
        self.assertEqual(res["total"], 3)
        self.assertEqual(res["open_count"], 1)
        by_key = {(r["ip"], r["port"]): r for r in res["results"]}
        self.assertEqual(by_key[("8.8.8.8", 22)]["status"], "open")
        self.assertIn("SSH-2.0-OpenSSH_9.0", by_key[("8.8.8.8", 22)]["detail"])
        self.assertEqual(by_key[("8.8.8.8", 80)]["status"], "refused")
        self.assertEqual(by_key[("1.1.1.1", 443)]["status"], "filtered")


if __name__ == "__main__":
    unittest.main()
