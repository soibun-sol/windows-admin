<#
.SYNOPSIS
Reports locked-out AD accounts and recent lockout events (Event ID 4740).

.DESCRIPTION
Read-only report. Combines two sources:
  1. Accounts that are locked out right now (Search-ADAccount + Get-ADUser).
  2. Event ID 4740 entries from the Security log of the PDC emulator
     for the last -Hours hours.

Lockouts are always forwarded to the PDC emulator, so its Security log
holds every 4740 event in the domain. That is why the default server is
(Get-ADDomain).PDCEmulator instead of whichever DC answers first.

The event log is read through PowerShell remoting (Invoke-Command), which
needs only WinRM. If that fails, the script falls back to Get-WinEvent
-ComputerName, which needs the Remote Event Log Management firewall rules
on the DC. If both fail, a warning is shown and the report continues with
the locked-account data only.

.PARAMETER Hours
How far back to look for 4740 events. Default 24. Valid range 1 to 720.

.PARAMETER Server
Domain controller to query. Default (empty) uses the PDC emulator.

.PARAMETER LockedOnly
Only report accounts that are still locked right now.

.EXAMPLE
.\Get-LockoutReport.ps1
Shows locked accounts and lockout events from the last 24 hours.

.EXAMPLE
.\Get-LockoutReport.ps1 -Hours 72 -LockedOnly | Format-Table -AutoSize
Shows only accounts still locked, with events counted over 72 hours.

.EXAMPLE
.\Get-LockoutReport.ps1 -Hours 168 | Export-Csv lockouts.csv -NoTypeInformation
Exports a week of lockout activity to CSV.

.NOTES
Requires the ActiveDirectory module (RSAT), Domain Admin rights (or
Security log read rights), and WinRM access to the DC.
This script never changes anything. To unlock accounts, pipe the names
to Unlock-ADAccount yourself after reviewing the report.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 720)]
    [int]$Hours = 24,

    [string]$Server = '',

    [switch]$LockedOnly
)

Import-Module ActiveDirectory -ErrorAction Stop

# Default to the PDC emulator: it receives every lockout notification.
if ([string]::IsNullOrWhiteSpace($Server)) {
    $Server = (Get-ADDomain -ErrorAction Stop).PDCEmulator
}
Write-Verbose "Using server: $Server"

$start = (Get-Date).AddHours(-$Hours)

# ---- Step 1: accounts locked right now --------------------------------
# BadLogonCount and LastBadPasswordAttempt are NOT replicated, so we ask
# the same DC (-Server) that handles lockouts to get meaningful values.
$lockedNow = @{}
$locked = Search-ADAccount -LockedOut -UsersOnly -Server $Server `
    -ErrorAction Stop
foreach ($acct in $locked) {
    $u = Get-ADUser -Identity $acct.SamAccountName -Server $Server `
        -Properties LockedOut, lockoutTime, BadLogonCount, `
        LastBadPasswordAttempt -ErrorAction Stop
    # Search-ADAccount can still list an account whose lockout already timed out
    # (lockoutTime is left set); the computed LockedOut property is the truth.
    if ($u.LockedOut) { $lockedNow[$u.SamAccountName.ToLower()] = $u }
}

# ---- Step 2: lockout events (4740) from the DC Security log -----------
$events = @()
try {
    # Preferred path: WinRM. Work happens on the DC, and only plain
    # objects come back, so nothing special is needed to deserialize.
    $events = @(Invoke-Command -ComputerName $Server -ErrorAction Stop `
        -ScriptBlock {
            param($start)
            Get-WinEvent -FilterHashtable @{
                LogName   = 'Security'
                Id        = 4740
                StartTime = $start
            } -ErrorAction SilentlyContinue | ForEach-Object {
                [pscustomobject]@{
                    TimeCreated    = $_.TimeCreated
                    User           = $_.Properties[0].Value
                    # In 4740 the TargetDomainName field holds the name
                    # of the computer where the bad passwords came from.
                    CallerComputer = $_.Properties[1].Value
                }
            }
        } -ArgumentList $start)
}
catch {
    Write-Verbose "Invoke-Command failed: $($_.Exception.Message)"
    try {
        # Fallback: classic remote event log access (RPC). Needs the
        # Remote Event Log Management firewall rules on the DC.
        $events = @(Get-WinEvent -ComputerName $Server -FilterHashtable @{
                LogName   = 'Security'
                Id        = 4740
                StartTime = $start
            } -ErrorAction Stop | ForEach-Object {
                [pscustomobject]@{
                    TimeCreated    = $_.TimeCreated
                    User           = $_.Properties[0].Value
                    CallerComputer = $_.Properties[1].Value
                }
            })
    }
    catch {
        # "No events were found" is not an error: it just means no
        # lockouts happened, so stay quiet in that case.
        if ($_.Exception.Message -notmatch 'No events were found') {
            Write-Warning ("Could not read the Security log on {0}. " -f $Server +
                "Check WinRM (PowerShell remoting) or enable the " +
                "Remote Event Log Management firewall rules. " +
                "Reason: $($_.Exception.Message)")
        }
        $events = @()
    }
}

# ---- Step 3: combine per user -----------------------------------------
$byUser = @{}
foreach ($e in $events) {
    if (-not $e.User) { continue }
    $key = ([string]$e.User).ToLower()
    if (-not $byUser.ContainsKey($key)) { $byUser[$key] = @() }
    $byUser[$key] += $e
}

if ($LockedOnly) {
    $names = @($lockedNow.Keys)
}
else {
    $names = @($lockedNow.Keys) + @($byUser.Keys) | Sort-Object -Unique
}

$rows = foreach ($name in $names) {
    $user = $lockedNow[$name]
    $evts = @()
    if ($byUser.ContainsKey($name)) {
        $evts = @($byUser[$name] | Sort-Object TimeCreated -Descending)
    }

    # Newest event wins; otherwise fall back to the lockoutTime attribute.
    $lastLockout = $null
    $caller      = 'Unknown'
    if ($evts.Count -gt 0) {
        $lastLockout = $evts[0].TimeCreated
        if ($evts[0].CallerComputer) { $caller = $evts[0].CallerComputer }
    }
    elseif ($user -and $user.lockoutTime -and $user.lockoutTime -gt 0) {
        $lastLockout = [DateTime]::FromFileTime([int64]$user.lockoutTime)
    }

    # Users who are in the events but not locked now (already unlocked or
    # timed out) still need a name and bad-logon data, so look them up.
    if (-not $user) {
        $user = Get-ADUser -Filter "SamAccountName -eq '$name'" `
            -Server $Server -ErrorAction SilentlyContinue `
            -Properties BadLogonCount, LastBadPasswordAttempt
    }

    [pscustomobject]@{
        SamAccountName        = if ($user) { $user.SamAccountName } else { $name }
        Name                  = if ($user) { $user.Name } else { $null }
        LockedOutNow          = $lockedNow.ContainsKey($name)
        LastLockout           = $lastLockout
        CallerComputer        = $caller
        LockoutEvents         = $evts.Count
        BadLogonCount         = if ($user) { $user.BadLogonCount } else { $null }
        LastBadPasswordAttempt = if ($user) { $user.LastBadPasswordAttempt } else { $null }
    }
}

$rows = @($rows)
$rows

$lockedCount = $lockedNow.Count
$eventCount  = $events.Count
$sources = @($events | Where-Object { $_.CallerComputer } |
    ForEach-Object { $_.CallerComputer } | Sort-Object -Unique)
$srcText = if ($sources.Count -gt 0) { $sources -join ', ' } else { 'none' }
Write-Host ("Locked now: {0} | Lockout events in last {1}h: {2} | " -f `
    $lockedCount, $Hours, $eventCount + "Source computers: $srcText")
