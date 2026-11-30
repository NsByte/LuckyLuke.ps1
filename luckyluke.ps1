function Check-WritablePaths {
<#
.SYNOPSIS
    Find paths where the current user has write/change rights (priv-esc recon).

.DESCRIPTION
    Default behaviour (just: Check-WritablePaths <path>) is unchanged: recursively
    lists every item writable by owner / current user / groups.

    Extras:
      -Rights Write,Modify,FullControl,...  only match these rights (default Write)
      -Include *.dll,*.exe                  only items matching these leaf-name wildcards
      -Files / -Folders                     only files / only directories
      -Exclude <wildcards>                  skip paths matching these
      -Depth <n>                            limit recursion depth (0 = unlimited, default)
      -NoRecurse                            only look at the top level
      -Check Owner,User,Group               which match types to report (default all)
      -AsObject                             emit objects (Path,Type,Match,Identity,Rights) instead of text
      -Progress                             show progress bar (opt-in; off by default so it never
                                            overlaps your output in the console)
      -Summary                              print a count summary at the end
      -v 1..3                               verbosity (1 = show WHY it matches, 2 = +errors, 3 = debug)

.EXAMPLE
    Check-WritablePaths C:\Program Files
    Check-WritablePaths C:\Windows -Include *.exe,*.dll -Rights Modify -v 1
    Check-WritablePaths C:\ -Depth 2 -Folders -AsObject
#>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory=$true, Position=0)]
        [string]$Path,

        [ValidateSet(0, 1, 2, 3)]
        [int]$v = 0,                      # 0 = paths only (default), 1 = +reason, 2 = +errors, 3 = debug

        [string]$Domain = $null,          # Optional domain for SID resolution (verbose/debug output)

        # --- recursion control ---
        [ValidateRange(0, 99)]
        [int]$Depth = 0,                  # 0 = unlimited (default, same as original behaviour)
        [switch]$NoRecurse,

        # --- rights filter ---
        [ValidateSet('Write','WriteData','AppendData','WriteAttributes','WriteExtendedAttributes',
                     'Modify','ChangePermissions','TakeOwnership','Delete','FullControl')]
        [string[]]$Rights = @('Write'),   # default: exactly the original 'Write' check

        # --- item filters ---
        [string[]]$Include,               # e.g. *.dll,*.exe  (matched on leaf name)
        [switch]$Files,                   # only files
        [switch]$Folders,                 # only directories
        [string[]]$Exclude,               # e.g. 'Windows\WinSxS\*' (matched on full path)

        # --- which grants to report ---
        [ValidateSet('Owner','User','Group')]
        [string[]]$Check = @('Owner','User','Group'),

        # --- output / UX ---
        [switch]$AsObject,                # pipe-friendly objects instead of Write-Host
        [switch]$Progress,                # opt-in: show the progress bar (can overlap output in conhost)
        [switch]$NoProgress,              # kept for backwards compat; bar is off by default now
        [switch]$Summary
    )

    #region --- one-time setup (this is where the speed comes from) -----------------
    $identity  = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $userName  = $identity.Name

    # Build a lookup of EVERY identity that counts as "us": user name, bare name,
    # user SID, and every group (name + SID). Translating groups is done ONCE here
    # instead of per-item per-group like the old version.
    $lookup = @{}
    $add = {
        param($val)
        if ($val) { $lookup["$val".ToLower()] = $true }
    }
    & $add $userName
    if ($userName -match '\\') { & $add ($userName -split '\\')[-1] }   # bare name w/o domain
    & $add $identity.User.Value

    $groupNames = @()
    foreach ($g in $identity.Groups) {
        try {
            $name = $g.Translate([System.Security.Principal.NTAccount]).Value
            $groupNames += $name
            & $add $name
            if ($name -match '\\') { & $add ($name -split '\\')[-1] }
        } catch { }
        & $add $g.Value                                                 # raw SID always works
    }

    # Combine requested rights into one mask. A simple -band against this mask is a
    # single fast check per ACE (and identical to the old 'Write' check by default).
    $mask = [System.Security.AccessControl.FileSystemRights]0
    foreach ($r in $Rights) {
        $mask = $mask -bor [System.Security.AccessControl.FileSystemRights]$r
    }
    #endregion

    # Optional SID resolver - only used for debug/verbose output, never in the hot path
    function Resolve-SID ($sid) {
        if ($v -ge 3) { Write-Host "[DEBUG] Resolving SID: $sid" -ForegroundColor Cyan }
        try {
            if ($Domain) { Convert-SidToName -SID $sid -Domain $Domain }
            else         { Convert-SidToName -SID $sid }
        } catch {
            if ($v -ge 3) { Write-Host "[DEBUG] SID resolution failed for: $sid" -ForegroundColor Red }
            return $null
        }
    }

    # Returns the list of reasons ('Owner','User <x>','Group <y>') the ACL is writable by us
    function Get-WritableReasons ($acl) {
        $reasons = @()

        if ($Check -contains 'Owner') {
            $owner = "$($acl.Owner)"
            if ($lookup.ContainsKey($owner.ToLower())) {
                $reasons += "Owner"
            }
        }

        foreach ($ace in $acl.Access) {
            if ($ace.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) { continue }
            if (-not ($ace.FileSystemRights -band $mask)) { continue }

            $id = "$($ace.IdentityReference)"
            if (-not $lookup.ContainsKey($id.ToLower())) { continue }

            if ($id -eq $userName -or $id -eq $identity.User.Value -or
                ($userName -match '\\' -and $id -eq ($userName -split '\\')[-1])) {
                if ($Check -contains 'User') { $reasons += "User" }
            } else {
                if ($Check -contains 'Group') { $reasons += "Group ($id)" }
            }
        }
        return $reasons
    }

    # Item filters (leaf-name wildcard / file-vs-folder)
    function Test-Filters ($item) {
        if ($Files   -and $item.PSIsContainer)      { return $false }
        if ($Folders -and -not $item.PSIsContainer) { return $false }

        if ($Include) {
            $ok = $false
            foreach ($pat in $Include) { if ($item.Name -like $pat) { $ok = $true; break } }
            if (-not $ok) { return $false }
        }
        if ($Exclude) {
            foreach ($pat in $Exclude) { if ($item.FullName -like $pat) { return $false } }
        }
        return $true
    }

    function Show-Hit ($item, $reason) {
        $script:Found++
        if ($AsObject) {
            [pscustomobject]@{
                Path     = $item.FullName
                Type     = if ($item.PSIsContainer) { 'Directory' } else { 'File' }
                Match    = $reason
                Identity = $userName
                Rights   = ($Rights -join ',')
            }
            return
        }

        # v0 keeps the original bare-path output (printed once per item, no dupes)
        if ($v -ge 1) {
            switch -Wildcard ($reason) {
                'Owner*'  { Write-Host "Writable by owner ($userName): $($item.FullName)" }
                'User*'   { Write-Host "Writable by current user ($userName): $($item.FullName)" }
                'Group*'  { Write-Host "Writable by $reason`: $($item.FullName)" }
                default   { Write-Host "$($item.FullName)" }
            }
        } else {
            Write-Host "$($item.FullName)"
        }
    }

    #endregion

    if (-Not (Test-Path -Path $Path)) {
        if ($v -ge 1) { Write-Host "The path '$Path' does not exist." -ForegroundColor Red }
        return
    }

    $script:Found    = 0
    $script:Seen     = 0
    $script:Errors   = 0
    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()

    function Check-WritableItems {
        param (
            [string]$CurrentPath,
            [int]$Level = 1
        )

        $items = Get-ChildItem -Path $CurrentPath -ErrorAction SilentlyContinue

        if (-Not $items -and $v -ge 3) {
            Write-Host "Cannot list contents of '$CurrentPath' (access denied or empty)." -ForegroundColor Yellow
        }

        foreach ($item in $items) {
            $script:Seen++
            if ($Progress -and -not $NoProgress -and ($script:Seen % 25 -eq 0)) {
                Write-Progress -Activity "Check-WritablePaths" `
                               -Status "$script:Seen scanned | $($script:Found) writable | $($item.FullName)" `
                               -Id 1337
            }

            try {
                if (Test-Filters $item) {
                    $acl = Get-Acl -Path $item.FullName -ErrorAction Stop

                    if ($v -ge 3) {
                        Write-Host "[DEBUG] $($item.FullName)" -ForegroundColor Cyan
                        Write-Host "[DEBUG] Owner: $($acl.Owner)" -ForegroundColor DarkCyan
                    }

                    $reasons = Get-WritableReasons $acl
                    if ($reasons.Count -gt 0) {
                        if ($v -ge 1) {
                            foreach ($r in ($reasons | Select-Object -Unique)) { Show-Hit $item $r }
                        } else {
                            Show-Hit $item 'Any'   # bare path, printed once
                        }
                    }
                }
            } catch {
                $script:Errors++
                if ($v -ge 2) {
                    Write-Host "Error accessing '$($item.FullName)': $_" -ForegroundColor Red
                }
                continue
            }

            if (-not $NoRecurse -and ($Depth -eq 0 -or $Level -lt $Depth) -and $item.PSIsContainer) {
                Check-WritableItems -CurrentPath $item.FullName -Level ($Level + 1)
            }
        }
    }

    Check-WritableItems -CurrentPath $Path

    if ($Progress -and -not $NoProgress) {
        Write-Progress -Activity "Check-WritablePaths" -Id 1337 -Completed
    }

    if ($Summary -or $v -ge 2) {
        $stopwatch.Stop()
        Write-Host ""
        Write-Host "Done: $($script:Seen) items scanned, $($script:Found) writable, $($script:Errors) errors in $([math]::Round($stopwatch.Elapsed.TotalSeconds,1))s" -ForegroundColor Green
    }

    # Handy alias so old muscle memory keeps working:
    #   Set-Alias Find-WriteablePaths Check-WritablePaths
}

# Backwards-compatible alias with the original function name
if (-not (Get-Alias Find-WriteablePaths -ErrorAction SilentlyContinue)) {
    Set-Alias -Name Find-WriteablePaths -Value Check-WritablePaths -Scope Global -ErrorAction SilentlyContinue
}
