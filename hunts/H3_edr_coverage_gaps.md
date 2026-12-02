# H3 — EDR coverage gaps (the hosts the attacker is looking for)

**Hypothesis.** The attacker is concentrating activity on hosts without an EDR sensor. CrowdStrike reports
that VAPOR PANDA's operator explicitly instructed its agents to find domain Windows machines without the
Falcon sensor. Your blind spots are the attacker's target list.

**ATT&CK:** T1518.001, T1021

## Step 1 — Build the list of unmanaged hosts
```powershell
# All enabled computer accounts that logged on in the last 30 days
$ad = Get-ADComputer -Filter {Enabled -eq $true} -Properties LastLogonDate,OperatingSystem |
      Where-Object LastLogonDate -gt (Get-Date).AddDays(-30) | Select -Expand Name
# Export your EDR inventory to edr_hosts.txt (one hostname per line), then:
$edr = Get-Content .\edr_hosts.txt
Compare-Object $ad $edr | Where-Object SideIndicator -eq '<=' | Select -Expand InputObject
```

In Defender XDR: `DeviceInfo | summarize arg_max(Timestamp, *) by DeviceName | where OnboardingStatus != "Onboarded"`.

## Step 2 — Who talks to them?
Run `kql/09_lateral_movement_to_unmanaged_hosts.kql`. Admin-protocol connections into an unmanaged host
from a workstation are the highest priority.

## Step 3 — Look for the discovery itself
`sigma/proc_creation_win_edr_presence_discovery.yml` and the temporal correlation
`sigma/correlations/corr_edr_discovery_then_tunnel.yml`.

## Step 4 — Close the gap
Pay special attention to "servers no one thinks are reachable from the internet". CrowdStrike explicitly
recommends EDR there too. Mail servers, VPN-adjacent jump hosts and legacy Linux boxes are the usual gaps.
