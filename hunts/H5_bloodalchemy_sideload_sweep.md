# H5 — BLOODALCHEMY side-load sweep

**Hypothesis.** A renamed GameHook binary (`svchost.exe`) side-loads `graphics-hook-filter64.dll`, which
decrypts `graphics-hook_config.bin` (BLOODALCHEMY). CrowdStrike observed this at a Middle East interior
ministry and a Latin American foreign ministry. Note: CrowdStrike does **not** say BLOODALCHEMY was found at
the Greek entity; this hunt is about the actor's known toolkit.

**ATT&CK:** T1574.001, T1036.005

## Endpoint sweep (PowerShell, run via your RMM / EDR live response)
```powershell
$names = 'graphics-hook-filter64.dll','graphics-hook_config.bin'
Get-PSDrive -PSProvider FileSystem | ForEach-Object {
  Get-ChildItem -Path $_.Root -Recurse -Force -ErrorAction SilentlyContinue -Include $names
} | Select FullName,Length,LastWriteTime

# svchost.exe anywhere other than the system directories
Get-ChildItem C:\ -Recurse -Force -Filter svchost.exe -ErrorAction SilentlyContinue |
  Where-Object { $_.DirectoryName -notmatch '^C:\\Windows\\(System32|SysWOW64|WinSxS)' } |
  Select FullName,@{n='SHA256';e={(Get-FileHash $_.FullName).Hash}}
```

## YARA
`yara/bloodalchemy_vapor_panda.yar` matches the development path string `ProjectX\Merman_New` that
CrowdStrike reported inside the sample, plus the loader/payload file-name pair.
```bash
yara -r yara/bloodalchemy_vapor_panda.yar /mnt/triage_image
```

## Telemetry
- `sigma/proc_creation_win_svchost_masquerade_gamehook.yml`
- `sigma/image_load_win_graphics_hook_dll_by_svchost.yml`
- `kql/08_bloodalchemy_ioc_sweep.kql`
