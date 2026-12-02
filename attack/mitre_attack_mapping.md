# MITRE ATT&CK mapping

Techniques are from CrowdStrike's VAPOR PANDA / ARTEX report (Oct 2026) and SafeBreach's analysis.
"Greek case" marks steps CrowdStrike described for the compromised Greek government entity.

| Tactic | ID | Technique | Observed | Greek case | Coverage in this repo |
|---|---|---|---|---|---|
| Resource Development | T1588.007 | Obtain Capabilities: AI | ARTEX + DeepSeek + 2nd LLM | ✓ | Sigma `artex_framework_markers` |
| Initial Access | T1078 | Valid Accounts | Leaked creds, VPN client key | ✓ | KQL 04, Hunt H1/H2 |
| Initial Access | T1133 | External Remote Services | VPN into internal network | ✓ | KQL 04, Hunt H2 |
| Initial Access | T1190 | Exploit Public-Facing App | SAML + XXE chain (pharma) | | KQL 07, Hunt H6 |
| Execution | T1651 | Cloud Administration Command | Commands via cloud systems manager | | KQL 10, Sigma `artex_framework_markers` |
| Persistence | T1505.003 | Web Shell | JSP / PHP shells | | Sigma `webshell_dropped_by_web_server`, Hunt H6 |
| Privilege Escalation | T1134.001 | Token Impersonation (RBCD) | RBCD to impersonate privileged account | | Sigma `rbcd_attribute_modified` |
| Defense Evasion | T1574.001 | DLL Side-Loading | GameHook → graphics-hook-filter64.dll | | Sigma `graphics_hook_dll_by_svchost`, YARA, Hunt H5 |
| Defense Evasion | T1036.005 | Masquerading: Match Legit Name | GameHook renamed svchost.exe | | Sigma `svchost_masquerade_gamehook` |
| Credential Access | T1606 | Forge Web Credentials | Forged mail admin token from unrotated keys | ✓ | KQL 01/02, Hunt H1 |
| Credential Access | T1606.002 | Forge Web Credentials: SAML | Unsigned SAML assertions | | Hunt H1 (federation keys) |
| Credential Access | T1552.005 | Cloud Instance Metadata API | IMDS via XXE | | KQL 07 |
| Credential Access | T1552.001 | Credentials in Files | VPN config in Sent Items | ✓ | KQL 03, Hunt H2, `tools/vpn_secret_hunter.py` |
| Credential Access | T1555 | Credentials from Password Stores | LAPS password reads | | Sigma `laps_password_read` |
| Credential Access | T1110.003 | Password Spraying | Sub-lockout, ~1s cadence | | Sigma correlation `low_and_slow_password_spray`, KQL 05 |
| Discovery | T1518.001 | Security Software Discovery | Find hosts without Falcon | | Sigma `edr_presence_discovery`, KQL 09, Hunt H3 |
| Discovery | T1082 / T1016 / T1033 | System / network / owner discovery | Scripted host recon | | Sigma correlation `machine_speed_host_recon` |
| Discovery | T1580 / T1526 | Cloud infrastructure / service discovery | Rapid cloud enumeration | | KQL 10 |
| Collection | T1114.002 | Remote Email Collection | Mailboxes read with forged token | ✓ | KQL 01/02 |
| Command & Control | T1572 | Protocol Tunneling | Chisel, SoftEther | | Sigma `chisel_softether_tunnel`, correlation `edr_discovery_then_tunnel`, Hunt H4 |
| Command & Control | T1090.003 | Multi-hop Proxy | Tor, SOCKS, compromised relay | | KQL 04, Hunt H4 |
| Persistence | T1098.001 / .002 / .003 | Account Manipulation | (defensive coverage for token → durable access) | | KQL 02, KQL 06 |

## ATT&CK Navigator
`attack/navigator_layer.json` can be loaded at https://mitre-attack.github.io/attack-navigator/ (Enterprise).
