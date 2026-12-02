# H4 — Chisel and SoftEther on the wire

**Hypothesis.** Operator traffic is tunnelled through Chisel (HTTP/WebSocket + SSH) or SoftEther (VPN over
HTTPS) out of a compromised host. VAPOR PANDA used both, plus Tor and SOCKS proxies (CrowdStrike, Oct 2026).

**ATT&CK:** T1572, T1090.003

## Chisel
Chisel upgrades an HTTP connection to a WebSocket and runs SSH inside it. Current versions negotiate the
sub-protocol `chisel-v3`.

**Zeek (http.log / websocket)**
```
# Any WebSocket upgrade that advertises the chisel sub-protocol
cat http.log | zeek-cut ts id.orig_h id.resp_h host uri user_agent | grep -i "chisel"
# If you log request headers: look for  Sec-WebSocket-Protocol: chisel-v3
```

**Suricata**
```
alert http any any -> any any (msg:"Chisel tunnel WebSocket upgrade"; flow:to_server,established; \
  http.header; content:"Sec-WebSocket-Protocol|3a 20|chisel-"; nocase; sid:9260001; rev:1;)
```
(Over TLS you need TLS inspection or a proxy log; otherwise fall back to long-lived WebSocket sessions to rare destinations.)

## SoftEther
- Default ports 443, 992, 1194, 5555 — a workstation holding a long-lived 443/5555 session to a VPS is suspicious.
- SoftEther's HTTPS handshake posts to `/vpnsvc/connect.cgi` and `/vpnsvc/vpn.cgi`; proxies that log URLs will show it.
```
grep -E "/vpnsvc/(connect|vpn)\.cgi" proxy.log
```

## Behavioural fallback (works on encrypted traffic)
Long duration (> 4h) + low, steady byte rate + rare destination ASN + initiated by a non-browser process.
Pivot from DeviceNetworkEvents on the process (`chisel.exe`, renamed binaries in `%TEMP%`, `%ProgramData%`).
