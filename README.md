# LuckyLuke.ps1

Minimal recon script for Windows priv-esc: recursively finds paths where the current user has write/change rights.

## Usage

```powershell
ipmo .\luckyluke.ps1

# everything writable, recursive (bare path output)
Check-WritablePaths C:\Users\luke

# hijackable binaries only
Check-WritablePaths C:\Windows -Include *.exe,*.dll -Rights Modify,FullControl

# directories only, show why they match
Check-WritablePaths C:\Program Files -Folders -v 1

# machine-wide sweep
Check-WritablePaths C:\ -Depth 2 -Summary
```

## Parameters

| Parameter | Description |
|---|---|
| `-Rights <rights>` | match specific rights: `Write`, `WriteData`, `AppendData`, `Modify`, `ChangePermissions`, `TakeOwnership`, `FullControl`, ... (default `Write`) |
| `-Include <wildcards>` | only items matching leaf-name patterns, e.g. `*.dll,*.exe` |
| `-Exclude <wildcards>` | skip paths, e.g. `'Windows\WinSxS\*'` |
| `-Files` / `-Folders` | only files / only directories |
| `-Depth <n>` / `-NoRecurse` | limit recursion (default unlimited) |
| `-Check Owner,User,Group` | which grants to report |
| `-AsObject` | emit objects (`Path`, `Type`, `Match`, `Rights`) for piping |
| `-Progress` | show a progress bar (off by default) |
| `-Summary` | print counts + runtime at the end |
| `-v 0..3` | `1` show match reason, `2` +errors, `3` ACL debug |
| `-Domain <name>` | domain hint for SID resolution (debug output) |

Output defaults to one bare path per writable item. With `-v 1`:

```
Writable by group (BUILTIN\Users): C:\Windows\Temp\evil.dll
```
