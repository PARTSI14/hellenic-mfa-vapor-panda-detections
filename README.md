# Hellenic MFA / VAPOR PANDA — Detection Pack

![Threat brief](docs/hellenic_mfa_threat_brief_light.png)
Behaviour-based detections, hunts and an IR playbook for the **November 2026 cyberattack on the Greek
Ministry of Foreign Affairs (ΥΠΕΞ) and Ministry of Justice**. The pack is built around the intrusion chain
CrowdStrike published for a compromised Greek government entity in its VAPOR PANDA / ARTEX report.

> **The lesson here is not the AI.** The way in was a 2022 export, keys nobody rotated, and a VPN profile
> sitting in someone's Sent Items. The AI agent just went through those doors faster than a human would.

---

## What is known (as of 2 Dec 2026)

| | Status | Source |
|---|---|---|
| Attack on MFA and Ministry of Justice, discovered Mon 30 Nov 2026 | **Confirmed** | Reuters; Greek government sources |
| MFA: access to the **unclassified** network that carries staff e-mail | Reported | Kathimerini, via Greek media |
| MFA classified network not breached | Government statement | Greek MFA sources (Ta Nea) |
| Ministry of Justice: investigation at an early stage, impact not assessed | Reported | Kathimerini |
| "A known Chinese group" may be responsible | Statement by the head of the National Cybersecurity Authority (ΕΑΚ), M. Bletsas, who did not name the group | Skai / Reuters |
| Group named as **VAPOR PANDA** | Media reports (Proto Thema, Skai), **not** an official attribution | Greek media |
| CrowdStrike: "a Greek government entity was compromised" in the ARTEX campaign | Published; CrowdStrike **does not name the entity** | CrowdStrike, Oct 2026 |

Greek media link the CrowdStrike case to the MFA, but **that link is not officially confirmed**. This pack
models the CrowdStrike-published chain and is useful whether or not the two turn out to be the same incident.

## Intrusion chain (CrowdStrike, Greek government entity)

```
01 OLD DATA           02 FORGE              03 READ               04 PIVOT
2022 directory   →    unrotated auth   →    admin token reads  →  VPN config from Sent Items
export from the       keys → forged         user mailboxes        + VPN client key from a
mail server           admin token                                 May 2024 e-mail leak → internal LAN
```

Wider campaign (VAPOR PANDA with the ARTEX agentic AI framework, from 17 Oct 2026, 200+ organisations in
14+ countries, mostly driven by the DeepSeek LLM): SAML + XXE → cloud IMDS, JSP/PHP web shells, RBCD, LAPS reads,
EDR-coverage discovery, BLOODALCHEMY side-loaded via a renamed GameHook `svchost.exe`, Chisel/SoftEther
tunnels, Tor/SOCKS proxying.

---

## Contents

| Folder | What | Count |
|---|---|---|
| `sigma/` | Sigma rules (Windows process, image-load, file, Security log) | 10 |
| `sigma/correlations/` | Sigma v2 correlations (machine-speed recon, low-and-slow spray, EDR-discovery → tunnel) | 3 |
| `kql/` | Microsoft Sentinel / Defender XDR analytics (mail, VPN, Entra, Azure, endpoint) | 10 |
| `hunts/` | Threat hunts: stale keys, VPN secrets in mail, EDR gaps, Chisel/SoftEther, BLOODALCHEMY, web shells | 6 |
| `tools/vpn_secret_hunter.py` | Scans .eml/.mbox/attachments for VPN profiles and private keys. **Never prints secrets.** Stdlib only, with tests | 1 |
| `yara/` | BLOODALCHEMY hunting rules | 3 rules |
| `iocs/` | CrowdStrike-published indicators (3 domains, 3 IPs, 3 SHA-256, ARTEX markers) | 12 |
| `playbooks/` | IR playbook: compromised mail server + VPN pivot | 1 |
| `attack/` | ATT&CK mapping + Navigator layer | — |

### Highlights

- **KQL 01 – one identity reading many mailboxes.** This is what a forged admin token looks like in the logs.
- **KQL 03 + `vpn_secret_hunter.py`.** Find every VPN profile and key that ever went through e-mail, then revoke it.
- **KQL 05 – metronome spray.** Flags failed logons across many accounts at an almost constant interval (low jitter), a sign of a machine rather than a person.
- **KQL 09 – connections into hosts without EDR.** The actor hunted for exactly these hosts.
- **Hunt H1 – stale keys.** Any key that existed when an export leaked and is still valid has to be rotated.

## Quick start

```bash
# Sigma → Sentinel / Defender (pySigma)
pip install pysigma pysigma-backend-kusto
sigma convert -t kusto -p microsoft_365_defender sigma/proc_creation_win_*.yml

# VPN secrets in a mail export
python3 tools/vpn_secret_hunter.py ./mail_export --format csv -o vpn_findings.csv

# Tests
python3 -m unittest discover -s tools/tests -v

# YARA
yara -r yara/bloodalchemy_vapor_panda.yar /path/to/triage
```

## Top 5 actions for any ministry or agency

1. **Rotate** mail server signing/auth keys, federation certs and service credentials that pre-date any known export or leak.
2. **Revoke and reissue** every VPN certificate or PSK that has ever been sent by e-mail. Move VPN onboarding to MDM with MFA.
3. **EDR on every server**, including "internal-only" mail servers and jump hosts.
4. **Alert on mailbox access by non-owners** (MailItemsAccessed or the mail server's admin/API logs).
5. **DLP** on outbound and internal mail for VPN profiles and private keys.

## Sources

- CrowdStrike — *VAPOR PANDA Uses AI-Driven ARTEX to Scale a Global Espionage Campaign* (Oct 2026): https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/
- SafeBreach — *ARTEX and VAPOR PANDA* (Nov 2026): https://www.safebreach.com/blog/artex-ai-pentest-framework-vapor-panda/
- Reuters, 1 Dec 2026 — Greek agency says Chinese group may be behind cyberattack on government ministries
- Kathimerini / Insomnia.gr, Proto Thema, Ta Nea, Skai (30 Nov – 2 Dec 2026)

## Disclaimer

Attribution is the job of national authorities. Everything here comes from public reporting, and the
detections need tuning before production use. Test in your own environment.

---
Detection engineering by **Stelios Partsinevelos** · [github.com/PARTSI14](https://github.com/PARTSI14)
