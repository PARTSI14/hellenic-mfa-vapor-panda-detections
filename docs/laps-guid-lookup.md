# Looking up LAPS attribute schemaIDGUIDs for Event 4662

Event 4662 records attribute access by **schemaIDGUID**, not by name. Legacy LAPS (`ms-Mcs-AdmPwd`) is a
schema extension, so its GUID is generated per forest. Look up your values once and paste them into
`sigma/win_security_laps_password_read.yml`.

```powershell
$schema = (Get-ADRootDSE).schemaNamingContext
'ms-Mcs-AdmPwd','msLAPS-Password','msLAPS-EncryptedPassword' | ForEach-Object {
  $o = Get-ADObject -SearchBase $schema -LDAPFilter "(lDAPDisplayName=$_)" -Properties schemaIDGUID
  if ($o) { '{0,-26} {1}' -f $_, ([guid]$o.schemaIDGUID) }
}
```

You also need a SACL that audits `Read Property` / `Control Access` on those attributes for computer
objects, and "Audit Directory Service Access" enabled on domain controllers.
