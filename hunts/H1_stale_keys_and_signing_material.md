# H1 — Stale keys and signing material ("the 2022 export problem")

**Hypothesis.** Authentication keys, signing certificates or secrets that existed when a directory or
mail-server export was taken (or leaked) are still valid today. This is how the Greek government entity
in the CrowdStrike report was compromised: a 2022 mail-server directory export contained authentication
keys that were likely never rotated, and the agent used them to forge an administrator token.

**ATT&CK:** T1606, T1552, T1078

## What to inventory (with creation / last-rotation date)

| Material | Where to look | Red flag |
|---|---|---|
| Exchange Server Auth Certificate (OAuth) | `Get-AuthConfig`, `Get-ExchangeCertificate` | Older than 12 months or older than any known leak |
| Mail server admin / API / pre-auth keys (Zimbra, Exchange, other) | Product config / admin console | Never rotated since install |
| AD FS token-signing & decrypting certs | `Get-AdfsCertificate` | AutoCertificateRollover disabled, cert > 1 year |
| Entra app secrets / certificates | Entra portal → App registrations / `Get-MgApplication` | Secret created before a known exposure, no expiry |
| krbtgt password | `Get-ADUser krbtgt -Properties pwdLastSet` | > 180 days, or not reset twice after an incident |
| VPN client certificates / PSKs | VPN gateway CA, PKI | Issued before May 2024 and still valid; shared PSK |
| Service account passwords | `Get-ADUser -Filter * -Properties pwdLastSet,ServicePrincipalName` | SPN accounts with pwdLastSet years ago |
| Backups & old exports | File shares, backup catalogues, cloud buckets | Directory/LDIF/PST exports reachable by users or the internet |

## Quick queries

```powershell
# Service and SPN accounts with old passwords
Get-ADUser -Filter {ServicePrincipalName -like "*"} -Properties ServicePrincipalName,pwdLastSet |
  Select Name,@{n='PwdLastSet';e={[datetime]::FromFileTime($_.pwdLastSet)}} |
  Where-Object PwdLastSet -lt (Get-Date).AddYears(-1) | Sort PwdLastSet

# krbtgt
Get-ADUser krbtgt -Properties pwdLastSet | Select @{n='PwdLastSet';e={[datetime]::FromFileTime($_.pwdLastSet)}}

# Exchange OAuth certificate
Get-AuthConfig | Select CurrentCertificateThumbprint
Get-ExchangeCertificate | Select Thumbprint,Subject,NotBefore,NotAfter,Services
```

```kql
// Entra: app credentials older than 365 days that are still valid (requires the Microsoft Graph data connector or an export)
// Alternatively run: Get-MgApplication -All | % { $_.PasswordCredentials + $_.KeyCredentials }
```

## Decision
Anything that pre-dates a known leak **and** is still valid = rotate now, then hunt for its use
(H2, KQL 01/02/04). Rotation without hunting leaves an attacker who already used the key in place.
