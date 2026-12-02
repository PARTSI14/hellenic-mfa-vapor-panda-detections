"""Unit tests for vpn_secret_hunter.py. Run:  python3 -m unittest discover -s tools/tests -v"""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from email.message import EmailMessage

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import vpn_secret_hunter as h  # noqa: E402

FAKE_WG = b"[Interface]\nAddress = 10.8.0.2/32\nPrivateKey = " + b"A" * 43 + b"=\n[Peer]\nEndpoint = vpn.example.gr:51820\n"
FAKE_OVPN = (b"client\ndev tun\nproto udp\nremote vpn.example.gr 1194\n<ca>\nMIIB...\n</ca>\n"
             b"<key>\n-----BEGIN PRIVATE KEY-----\nMIIEvQ...\n-----END PRIVATE KEY-----\n</key>\n")
SECRET_MARKER = b"MIIEvQ"


def make_eml(path, attachment_name, attachment_bytes, body="see attached"):
    msg = EmailMessage()
    msg["From"] = "it-helpdesk@example.gr"
    msg["To"] = "user@example.gr"
    msg["Subject"] = "Your VPN profile"
    msg["Message-ID"] = "<test-1@example.gr>"
    msg["Date"] = "Tue, 14 May 2024 10:00:00 +0300"
    msg.set_content(body)
    msg.add_attachment(attachment_bytes, maintype="application", subtype="octet-stream", filename=attachment_name)
    with open(path, "wb") as fh:
        fh.write(bytes(msg))


class ScanBytesTests(unittest.TestCase):
    def test_wireguard_private_key(self):
        labels = [l for l, _, _ in h.scan_bytes(FAKE_WG, "wg0.conf")]
        self.assertIn("WireGuard private key", labels)

    def test_ovpn_inline_key_extension_and_pem(self):
        res = h.scan_bytes(FAKE_OVPN, "user.ovpn")
        labels = [l for l, _, _ in res]
        self.assertTrue(any("OpenVPN profile (.ovpn" in l for l in labels))
        self.assertIn("OpenVPN profile with inline key", labels)
        self.assertIn("PEM private key", labels)
        self.assertNotIn("OpenVPN profile", labels)  # subsumed

    def test_pcf_group_password(self):
        data = b"[main]\nHost=vpn.example.gr\nGroupName=staff\nenc_GroupPwd=9F2C11ABCDEF0011\n"
        labels = [l for l, _, _ in h.scan_bytes(data, "staff.pcf")]
        self.assertIn("Cisco PCF group password", labels)

    def test_clean_text_has_no_findings(self):
        self.assertEqual(h.scan_bytes(b"Hello, the meeting is at 10:00 in room 4.", "note.txt"), [])


class EndToEndTests(unittest.TestCase):
    def test_eml_and_no_secret_leak(self):
        with tempfile.TemporaryDirectory() as d:
            make_eml(os.path.join(d, "sent1.eml"), "user.ovpn", FAKE_OVPN)
            out_path = os.path.join(d, "out.json")
            with redirect_stderr(io.StringIO()):
                rc = h.main([d, "--format", "json", "-o", out_path])
            self.assertEqual(rc, 1)
            with open(out_path, "rb") as fh:
                raw = fh.read()
            self.assertNotIn(SECRET_MARKER, raw, "secret material must never be written to output")
            rows = json.loads(raw)
            self.assertTrue(any(r["severity"] == "critical" for r in rows))
            self.assertEqual(rows[0]["subject"], "Your VPN profile")

    def test_mbox(self):
        with tempfile.TemporaryDirectory() as d:
            eml = os.path.join(d, "a.eml")
            make_eml(eml, "wg0.conf", FAKE_WG)
            with open(eml, "rb") as fh:
                body = fh.read()
            mbox_path = os.path.join(d, "Sent.mbox")
            with open(mbox_path, "wb") as fh:
                fh.write(b"From it-helpdesk@example.gr Tue May 14 10:00:00 2024\n" + body + b"\n")
            findings = h.scan_file(mbox_path)
            self.assertTrue(any(f.finding == "WireGuard private key" for f in findings))

    def test_clean_dir_returns_zero(self):
        with tempfile.TemporaryDirectory() as d:
            make_eml(os.path.join(d, "clean.eml"), "agenda.txt", b"Agenda: budget review")
            buf = io.StringIO()
            with redirect_stdout(buf), redirect_stderr(io.StringIO()):
                rc = h.main([d])
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
