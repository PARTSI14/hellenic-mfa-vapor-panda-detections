#!/usr/bin/env python3
"""
vpn_secret_hunter.py - find VPN profiles, client keys and private keys sitting in mail exports.

Why: In the VAPOR PANDA intrusion at a Greek government entity (CrowdStrike, Oct 2026), the AI agent
read mailboxes with a forged admin token, pulled VPN configurations out of a user's Sent Items and
combined them with a VPN client key from a May 2024 email leak to reach the internal network.
Every VPN secret that ever travelled by email should be found, revoked and reissued.

Input:  a directory (recursively) or a single file. Supports .eml, .mbox / mbox-format files, and
        loose files (attachments already extracted, e.g. from a Purview export).
Output: CSV or JSON findings. Secrets are NEVER printed - only the type of finding, the location and
        a SHA-256 fingerprint of the matched material so you can de-duplicate and match to your PKI.

Stdlib only. Python 3.8+.

Author: Stelios Partsinevelos
"""
from __future__ import annotations

import argparse
import csv
import email
import email.policy
import hashlib
import json
import mailbox
import os
import re
import sys
from dataclasses import asdict, dataclass
from email.message import EmailMessage
from typing import Iterable, Iterator, List, Optional, Tuple

MAX_PART_BYTES = 25 * 1024 * 1024  # skip giant parts

# Extensions that are VPN profiles / key containers on their own.
RISKY_EXTENSIONS = {
    ".ovpn": "OpenVPN profile",
    ".tblk": "Tunnelblick profile bundle",
    ".pcf": "Cisco VPN client profile",
    ".p12": "PKCS#12 key container",
    ".pfx": "PKCS#12 key container",
    ".mobileconfig": "Apple configuration profile",
    ".sswan": "strongSwan profile",
    ".nmconnection": "NetworkManager connection",
    ".wg": "WireGuard profile",
}

# Content signatures. Each: (finding name, severity, compiled regex).
CONTENT_RULES: List[Tuple[str, str, "re.Pattern[bytes]"]] = [
    ("PEM private key", "critical",
     re.compile(rb"-----BEGIN (?:RSA |EC |DSA |ENCRYPTED |OPENSSH )?PRIVATE KEY-----")),
    ("OpenVPN static key", "critical",
     re.compile(rb"-----BEGIN OpenVPN Static key V1-----", re.I)),
    ("OpenVPN profile with inline key", "critical",
     re.compile(rb"(?s)\bremote\s+\S+.*?<key>")),
    ("OpenVPN profile", "high",
     re.compile(rb"(?m)^\s*client\s*$(?s:.*?)^\s*remote\s+\S+")),
    ("WireGuard private key", "critical",
     re.compile(rb"(?s)\[Interface\].*?PrivateKey\s*=\s*[A-Za-z0-9+/]{42,44}=")),
    ("Cisco PCF group password", "critical",
     re.compile(rb"(?i)\b(?:enc_)?GroupPwd\s*=\s*\S{4,}")),
    ("FortiClient configuration", "high",
     re.compile(rb"(?i)<forticlient_configuration>")),
    ("IPsec pre-shared key", "high",
     re.compile(rb"(?i)\b(?:psk|pre[-_ ]?shared[-_ ]?key|leftpsk|rightpsk)\s*[:=]\s*\"?[^\s\"]{6,}")),
    ("Apple VPN payload", "high",
     re.compile(rb"com\.apple\.vpn\.managed")),
]

TEXTUAL_HINT = re.compile(rb"(?i)\b(vpn|forticlient|anyconnect|globalprotect|openvpn|wireguard|softether)\b")


@dataclass
class Finding:
    source_file: str
    message_id: str
    date: str
    sender: str
    recipients: str
    subject: str
    part_name: str
    finding: str
    severity: str
    fingerprint_sha256: str


def fingerprint(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def scan_bytes(data: bytes, name: str) -> List[Tuple[str, str, str]]:
    """Return list of (finding, severity, fingerprint) for one blob. Never returns secret material."""
    results: List[Tuple[str, str, str]] = []
    ext = os.path.splitext(name.lower())[1]
    if ext in RISKY_EXTENSIONS:
        results.append((f"{RISKY_EXTENSIONS[ext]} ({ext} attachment)", "high", fingerprint(data)))
    seen = set()
    for label, sev, rx in CONTENT_RULES:
        m = rx.search(data)
        if m and label not in seen:
            # "OpenVPN profile" is subsumed by the inline-key variant
            if label == "OpenVPN profile" and "OpenVPN profile with inline key" in seen:
                continue
            seen.add(label)
            results.append((label, sev, fingerprint(m.group(0))))
    return results


def _addr(msg, header: str) -> str:
    val = msg.get(header, "")
    return str(val).replace("\n", " ").strip()


def iter_message_parts(msg) -> Iterator[Tuple[str, bytes]]:
    for idx, part in enumerate(msg.walk()):
        if part.is_multipart():
            continue
        try:
            payload = part.get_payload(decode=True)
        except Exception:
            payload = None
        if not payload or len(payload) > MAX_PART_BYTES:
            continue
        name = part.get_filename() or f"part{idx}.{part.get_content_subtype() or 'bin'}"
        yield name, payload
        # nested message/rfc822
        if part.get_content_type() == "message/rfc822":
            try:
                inner = email.message_from_bytes(payload, policy=email.policy.default)
                yield from iter_message_parts(inner)
            except Exception:
                pass


def scan_message(msg, source: str) -> List[Finding]:
    out: List[Finding] = []
    meta = dict(
        source_file=source,
        message_id=_addr(msg, "Message-ID"),
        date=_addr(msg, "Date"),
        sender=_addr(msg, "From"),
        recipients=", ".join(filter(None, [_addr(msg, "To"), _addr(msg, "Cc")])),
        subject=_addr(msg, "Subject"),
    )
    for name, data in iter_message_parts(msg):
        for label, sev, fp in scan_bytes(data, name):
            out.append(Finding(part_name=name, finding=label, severity=sev, fingerprint_sha256=fp, **meta))
    return out


def looks_like_mbox(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(5) == b"From "
    except OSError:
        return False


def scan_file(path: str) -> List[Finding]:
    lower = path.lower()
    try:
        if lower.endswith(".mbox") or looks_like_mbox(path):
            findings: List[Finding] = []
            box = mailbox.mbox(path, factory=None, create=False)
            try:
                for key in box.iterkeys():
                    raw = box.get_bytes(key)
                    msg = email.message_from_bytes(raw, policy=email.policy.default)
                    findings.extend(scan_message(msg, f"{path}#{key}"))
            finally:
                box.close()
            return findings
        if lower.endswith(".eml"):
            with open(path, "rb") as fh:
                msg = email.message_from_binary_file(fh, policy=email.policy.default)
            return scan_message(msg, path)
        # loose file (already-extracted attachment)
        if os.path.getsize(path) > MAX_PART_BYTES:
            return []
        with open(path, "rb") as fh:
            data = fh.read()
        return [Finding(source_file=path, message_id="", date="", sender="", recipients="", subject="",
                        part_name=os.path.basename(path), finding=l, severity=s, fingerprint_sha256=f)
                for l, s, f in scan_bytes(data, path)]
    except Exception as exc:  # keep going on corrupt files
        print(f"[!] could not scan {path}: {exc}", file=sys.stderr)
        return []


def walk(target: str) -> Iterable[str]:
    if os.path.isfile(target):
        yield target
        return
    for root, _dirs, files in os.walk(target):
        for f in files:
            yield os.path.join(root, f)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Find VPN profiles and private keys in mail exports (never prints secrets).")
    ap.add_argument("target", help="file or directory (.eml, .mbox, extracted attachments)")
    ap.add_argument("--format", choices=["csv", "json"], default="csv")
    ap.add_argument("-o", "--output", help="output file (default: stdout)")
    ap.add_argument("--min-severity", choices=["high", "critical"], default="high")
    args = ap.parse_args(argv)

    if not os.path.exists(args.target):
        print(f"[!] not found: {args.target}", file=sys.stderr)
        return 2

    findings: List[Finding] = []
    for path in walk(args.target):
        findings.extend(scan_file(path))
    if args.min_severity == "critical":
        findings = [f for f in findings if f.severity == "critical"]

    out = open(args.output, "w", newline="", encoding="utf-8") if args.output else sys.stdout
    try:
        rows = [asdict(f) for f in findings]
        if args.format == "json":
            json.dump(rows, out, indent=2, ensure_ascii=False)
            out.write("\n")
        else:
            fields = list(Finding.__dataclass_fields__.keys())
            w = csv.DictWriter(out, fieldnames=fields)
            w.writeheader()
            w.writerows(rows)
    finally:
        if out is not sys.stdout:
            out.close()

    crit = sum(1 for f in findings if f.severity == "critical")
    print(f"[+] {len(findings)} findings ({crit} critical). Revoke and reissue anything still valid.", file=sys.stderr)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
