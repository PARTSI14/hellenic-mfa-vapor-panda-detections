# H2 — VPN profiles and client keys sitting in mailboxes

**Hypothesis.** VPN configuration files, client certificates/keys or pre-shared keys were sent by email at
some point and still sit in Sent Items / Inbox / archives. Anyone who reads those mailboxes (forged token,
stolen session, leaked PST) gets a ready-made path into the internal network. In the CrowdStrike report the
agent pulled VPN configurations from a user's sent mail and paired them with a VPN client key from a May
2024 email leak.

**ATT&CK:** T1552.001, T1114, T1133

## Step 1 — Find them

**Microsoft Purview Content Search (KQL syntax)**
```
(attachmentnames:*.ovpn OR attachmentnames:*.pcf OR attachmentnames:*.p12 OR attachmentnames:*.pfx
 OR attachmentnames:*.mobileconfig OR attachmentnames:*.tblk OR attachmentnames:*.sswan)
OR ("BEGIN OPENVPN STATIC KEY" OR "BEGIN PRIVATE KEY" OR "BEGIN RSA PRIVATE KEY" OR "PrivateKey =" OR "enc_GroupPwd")
```

**Defender for Office 365** — run `kql/03_vpn_config_attachments_in_mail.kql` over the maximum retention.

**Offline exports (.eml / .mbox / folders of attachments)** — use the bundled scanner, which never prints secrets:
```bash
python3 tools/vpn_secret_hunter.py /path/to/export --format csv -o findings.csv
```

## Step 2 — Triage every hit
1. Is the VPN profile / key still valid on the gateway? (Check the CA, certificate serial, PSK in use.)
2. Has it been used since the email date? Pull VPN logs for the certificate CN / user (KQL 04).
3. Was the mailbox read by anyone other than its owner? (KQL 01.)

## Step 3 — Fix
- Revoke & reissue every certificate/PSK found; never "just delete the email".
- Move VPN onboarding to MDM / a portal with MFA; block outbound VPN profiles in DLP.
- Add a DLP rule for the patterns above so it cannot happen again.
