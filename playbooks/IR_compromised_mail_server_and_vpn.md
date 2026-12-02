# IR Playbook — Compromised mail server + VPN pivot (government / diplomatic entity)

Scenario modelled on the publicly reported chain at a Greek government entity (CrowdStrike, Oct 2026):
**old directory export → unrotated keys → forged admin token → mailbox reading → VPN profile in Sent Items
+ leaked VPN client key → internal network.**

> Goal: remove the attacker's *keys*, not just their sessions. If you only reset passwords, a forged-token
> attacker walks straight back in.

---

## 0. Triggers
- Any hit from KQL 01/02 (mass mailbox access, impersonation grants), KQL 03/04 (VPN secrets / anomalous VPN), KQL 08 (IOCs).
- External notification (vendor, CERT, NCSA / ΕΑΚ, partner CERT) — treat as confirmed until disproven.
- Discovery of an old export (LDIF, directory dump, PST) in a public or broadly readable location.

## 1. Mobilise (hour 0–2)
- [ ] Open the incident, assign IC, comms lead, legal/DPO, and liaison to the national authority (in Greece: Εθνική Αρχή Κυβερνοασφάλειας / national CSIRT; NIS2 early warning within 24h).
- [ ] **Out-of-band comms**: assume the mail system is read by the adversary. Use a separate channel for IR coordination.
- [ ] Preserve: mail server logs (admin, EWS/API, auth), VPN gateway logs, AD security logs, EDR telemetry, proxy/DNS. Snapshot the mail server VM if possible.
- [ ] Do **not** tip off: avoid mass password resets or obvious blocks until scoping (step 2) is done, unless active damage is happening.

## 2. Scope (hour 2–24)
| Question | How |
|---|---|
| Which keys/certs/secrets could be in the leaked export? | Diff the export date against key creation dates (hunt H1) |
| Which mailboxes were read, by whom, from where? | KQL 01, mail server admin/API logs, MailItemsAccessed |
| Were permissions or rules added for persistence? | KQL 02 |
| Which VPN secrets live in mail? | Hunt H2 + `tools/vpn_secret_hunter.py` |
| Were those VPN credentials used? From where? | KQL 04, gateway logs by cert CN / user |
| What did the VPN sessions touch internally? | Firewall/NetFlow for the VPN pool IPs; KQL 09 for unmanaged targets |
| Any foothold on endpoints/servers? | Sigma pack, YARA, hunts H5/H6, KQL 08 |
| Any domain-level compromise? | RBCD (Sigma), LAPS reads, DCSync, new admins, krbtgt age |

## 3. Contain (once scoping gives a clear picture — same day)
- [ ] Disable / revoke **all VPN client certificates and PSKs** found in mail or issued before the leak date; force re-enrolment with MFA.
- [ ] Block attacker egress: IOC domains/IPs, Tor exit nodes on VPN and mail admin interfaces.
- [ ] Restrict mail admin interfaces/API to a management network.
- [ ] Isolate hosts with confirmed implants (EDR network containment).

## 4. Eradicate — rotate the trust anchors
Order matters. Rotate from the top of the trust chain down:
1. **Mail server signing / authentication keys** (Exchange Auth certificate, OAuth/partner app certs, product-specific admin/pre-auth keys).
2. Federation (AD FS token-signing) and Entra app secrets that touch mail.
3. **krbtgt twice** (with replication between resets) if any domain admin-level access is suspected.
4. Service accounts used by mail / VPN / backups.
5. VPN gateway CA if its private key could have been exposed; otherwise revoke & reissue client certs.
6. User passwords + session/token revocation (`Revoke-MgUserSignInSession`, mail server session flush).
7. Remove web shells, implants, malicious rules/permissions; rebuild hosts with confirmed implants.

## 5. Recover
- [ ] Re-enable VPN with certificate + MFA + device posture; no profiles via email.
- [ ] Monitor for 30 days with the Sigma/KQL pack at raised severity.
- [ ] Watch for re-entry attempts using old keys (failed token validations are a gift — alert on them).

## 6. Lessons learned
- Was there a **key rotation policy** after previous leaks (2022 export, May 2024 email leak)? If not, that's the root cause, not the AI tooling.
- EDR on every server, including "internal-only" mail and jump hosts.
- DLP rule blocking VPN profiles and private keys in mail (patterns in `tools/vpn_secret_hunter.py`).
- Separate classified / unclassified networks *and* the identities and keys that administer them.

## Communications notes
- Facts only. Attribution belongs to the national authorities. Use "reported / assessed" language until official.
- Assume the adversary reads anything sent through the compromised mail system.
