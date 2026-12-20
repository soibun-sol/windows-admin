<#
.SYNOPSIS
Reports stale (inactive) user and computer accounts in Active Directory.

.DESCRIPTION
Read-only report. Finds accounts under -SearchBase whose lastLogonTimestamp
is older than -DaysInactive days. Accounts that have never logged on are
flagged only if they were created before the cutoff, so brand-new accounts
are not reported by mistake.

lastLogonTimestamp is replicated between domain controllers but is only
updated when the value is about 9-14 days old. That lag is fine for a
30+ day report. lastLogon is more precise but is stored per DC and is not
replicated, so it would require querying every DC.

This script changes nothing in AD. It only uses Get-ADUser and
Get-ADComputer.

.PARAMETER DaysInactive
Number of days without a logon before an account is stale. Default 30.
Valid range 0 to 3650.

.PARAMETER SearchBase
Distinguished name of the OU to search. Default is the CORP OU.

.PARAMETER IncludeDisabled
Also report disabled accounts. By default only enabled accounts are checked.

.PARAMETER ObjectType
User, Computer or All. Default All.

.PARAMETER ExportCsv
Also write the results to a timestamped CSV file in -OutputFolder.

.PARAMETER OutputFolder
Folder for the CSV file. Created if missing. Default is ..\output relative
to the script folder.

.EXAMPLE
.\Get-StaleAccounts.ps1
Lists enabled users and computers with no logon in 30+ days.

.EXAMPLE
.\Get-StaleAccounts.ps1 -DaysInactive 90 -ObjectType Computer | Format-Table -AutoSize
Shows computers inactive for 90+ days as a table.

.EXAMPLE
.\Get-StaleAccounts.ps1 -IncludeDisabled -ExportCsv
Includes disabled accounts and saves a CSV in the output folder.

.NOTES
Requires the ActiveDirectory module (RSAT) and read access to the domain.
Strictly read-only. Review the list before disabling or deleting anything.
#>
[CmdletBinding()]
param(
    [ValidateRange(0, 3650)]
    [int]$DaysInactive = 30,

    [string]$SearchBase = 'OU=CORP,DC=corp,DC=home,DC=arpa',

    [switch]$IncludeDisabled,

    [ValidateSet('User', 'Computer', 'All')]
    [string]$ObjectType = 'All',

    [switch]$ExportCsv,

    [string]$OutputFolder = (Join-Path $PSScriptRoot '..\output')
)

Import-Module ActiveDirectory -ErrorAction Stop

$now    = Get-Date
$cutoff = $now.AddDays(-$DaysInactive)

# Properties we need beyond the defaults. lastLogonTimestamp is not
# returned unless asked for by name.
$userProps = @('lastLogonTimestamp', 'whenCreated', 'Enabled', 'Description')
$compProps = $userProps + 'OperatingSystem'

function ConvertTo-StaleRow {
    param($Account, [string]$Type)

    # lastLogonTimestamp is a 64-bit FILETIME. Null or 0 means never.
    $raw = $Account.lastLogonTimestamp
    $lastLogon = $null
    if ($raw -and $raw -gt 0) {
        $lastLogon = [DateTime]::FromFileTime([int64]$raw)
    }

    # Never logged on: judge by creation date so new accounts are skipped.
    if ($lastLogon) {
        $isStale = $lastLogon -lt $cutoff
    }
    else {
        $isStale = $Account.whenCreated -lt $cutoff
    }
    if (-not $isStale) { return }

    if ($lastLogon) {
        $lastText = $lastLogon.ToString('yyyy-MM-dd')
        $days     = [int][math]::Floor(($now - $lastLogon).TotalDays)
    }
    else {
        $lastText = 'Never'
        $days     = $null
    }

    [pscustomobject]@{
        ObjectType     = $Type
        Name           = $Account.Name
        SamAccountName = $Account.SamAccountName
        Enabled        = $Account.Enabled
        LastLogon      = $lastText
        DaysSinceLogon = $days
        WhenCreated    = $Account.whenCreated
        Description    = $Account.Description
        DistinguishedName = $Account.DistinguishedName
    }
}

$results = @()

if ($ObjectType -in 'User', 'All') {
    Write-Verbose 'Querying users...'
    $accounts = Get-ADUser -Filter * -SearchBase $SearchBase `
        -Properties $userProps -ErrorAction Stop
    foreach ($a in $accounts) {
        # Filter disabled in PowerShell so the logic is easy to read.
        if (-not $IncludeDisabled -and -not $a.Enabled) { continue }
        # Only add a row when the account is stale (the function returns nothing otherwise).
        $row = ConvertTo-StaleRow -Account $a -Type 'User'
        if ($row) { $results += $row }
    }
}

if ($ObjectType -in 'Computer', 'All') {
    Write-Verbose 'Querying computers...'
    $accounts = Get-ADComputer -Filter * -SearchBase $SearchBase `
        -Properties $compProps -ErrorAction Stop
    foreach ($a in $accounts) {
        if (-not $IncludeDisabled -and -not $a.Enabled) { continue }
        # Only add a row when the account is stale (the function returns nothing otherwise).
        $row = ConvertTo-StaleRow -Account $a -Type 'Computer'
        if ($row) { $results += $row }
    }
}

# Never-logged-on rows first (null days), then most days inactive first.
# Sorting a flag descending puts Never (flag 1) on top.
$sorted = $results | Sort-Object `
    @{ Expression = { if ($null -eq $_.DaysSinceLogon) { 1 } else { 0 } }; Descending = $true }, `
    @{ Expression = { $_.DaysSinceLogon }; Descending = $true }

# Emit to the pipeline so the caller can format or export it.
$sorted

if ($ExportCsv) {
    if (-not (Test-Path -LiteralPath $OutputFolder)) {
        New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null
    }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmm'
    $csv   = Join-Path $OutputFolder "stale-accounts-$stamp.csv"
    $sorted | Export-Csv -Path $csv -NoTypeInformation
    Write-Host "CSV written: $csv"
}

$userCount = @($results | Where-Object { $_.ObjectType -eq 'User' }).Count
$compCount = @($results | Where-Object { $_.ObjectType -eq 'Computer' }).Count
$uWord = if ($userCount -eq 1) { 'user' } else { 'users' }
$cWord = if ($compCount -eq 1) { 'computer' } else { 'computers' }
Write-Host ("Stale ({0}+ days): {1} {2}, {3} {4}" -f `
    $DaysInactive, $userCount, $uWord, $compCount, $cWord)
