<#
.SYNOPSIS
    Checks that this machine is ready to run the windows-admin scripts.

.DESCRIPTION
    Read-only. Reports on PowerShell version, domain membership, the
    ActiveDirectory module (RSAT), whether a domain controller answers,
    and whether the current user is a member of Domain Admins.

.EXAMPLE
    .\scripts\Test-Setup.ps1
#>
[CmdletBinding()]
param()

$results = [System.Collections.Generic.List[object]]::new()

function Add-Check {
    param([string]$Check, [bool]$Ok, [string]$Detail)
    $results.Add([pscustomobject]@{
        Check  = $Check
        Result = if ($Ok) { 'OK' } else { 'FAIL' }
        Detail = $Detail
    })
}

# 1. PowerShell version
$psv = $PSVersionTable.PSVersion
Add-Check 'PowerShell 5.1+' ($psv.Major -ge 5) "Version $psv"

# 2. Domain membership
$cs = Get-CimInstance Win32_ComputerSystem
Add-Check 'Domain joined' ([bool]$cs.PartOfDomain) "$($cs.Name) in $($cs.Domain)"

# 3. ActiveDirectory module (RSAT)
$adModule = Get-Module -ListAvailable -Name ActiveDirectory
Add-Check 'ActiveDirectory module' ([bool]$adModule) $(if ($adModule) { "Version $($adModule[0].Version)" } else { 'Install RSAT: Active Directory DS tools' })

# 4. A domain controller answers
$dcOk = $false; $dcDetail = 'Not tested (no AD module)'
if ($adModule) {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        $dc = Get-ADDomainController -Discover -ErrorAction Stop
        $dcOk = $true
        $dcDetail = "$($dc.HostName) ($($dc.IPv4Address))"
    } catch {
        $dcDetail = $_.Exception.Message
    }
}
Add-Check 'Domain controller reachable' $dcOk $dcDetail

# 5. Current user in Domain Admins (needed for the scripts that change things)
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
$daSid = $null
if ($dcOk) {
    try { $daSid = (Get-ADGroup 'Domain Admins' -ErrorAction Stop).SID } catch { }
}
$isDa = $false
if ($daSid) { $isDa = [bool]($me.Groups | Where-Object { $_ -eq $daSid }) }
Add-Check 'Running as Domain Admin' $isDa "$($me.Name)"

$results | Format-Table -AutoSize

if ($results.Result -contains 'FAIL') {
    Write-Warning 'One or more checks failed. Fix those before running the other scripts.'
} else {
    Write-Host 'All checks passed. Ready to run the windows-admin scripts.' -ForegroundColor Green
}
