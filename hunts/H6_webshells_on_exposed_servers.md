# H6 — Web shells on internet-facing servers

**Hypothesis.** JSP/PHP web shells were planted on exposed web/app servers (including webmail front-ends)
for persistence. ARTEX agents were explicitly instructed to write web shells (CrowdStrike, Oct 2026).

**ATT&CK:** T1505.003, T1190

## Linux / app servers
```bash
# Script files changed in the last 60 days under common web roots
find /var/www /opt /usr/share/nginx /srv /opt/zimbra/jetty* /usr/local/tomcat* -type f \
  \( -name "*.jsp" -o -name "*.jspx" -o -name "*.php" -o -name "*.phtml" \) -mtime -60 -ls 2>/dev/null

# Classic web-shell primitives
grep -RIlE "Runtime\.getRuntime\(\)\.exec|ProcessBuilder|eval\(\$_(POST|GET|REQUEST)|base64_decode\(\$_|assert\(\$_|shell_exec|passthru" \
  /var/www /opt /srv 2>/dev/null
```

## Windows / IIS / Exchange
```powershell
$roots = 'C:\inetpub','C:\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy'
Get-ChildItem $roots -Recurse -Include *.aspx,*.ashx,*.asmx,*.jsp,*.php -ErrorAction SilentlyContinue |
  Where-Object LastWriteTime -gt (Get-Date).AddDays(-60) | Select FullName,LastWriteTime,Length
```

## Logs
- Web access logs: POSTs to static-looking files, rare URIs with 200s and small bodies, requests from Tor/VPS ASNs.
- Process telemetry: `w3wp.exe` / `java` / `php-fpm` spawning `cmd.exe`, `sh`, `bash`, `powershell.exe`.

## Baseline
Hash the web root after every deploy (`sha256sum` / `Get-FileHash`) and diff weekly — the cheapest web-shell detector there is.
