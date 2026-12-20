<#
.SYNOPSIS
Offboards one or more employees in Active Directory.

.DESCRIPTION
For each account: records its group memberships, disables it, resets the
password to a random 24-character value (never shown), removes it from its
groups, writes an audit note in the Description, and moves it to the
Disabled Users OU. Every change is behind its own ShouldProcess call, so
-WhatIf and -Confirm work step by step.

The account is refused (error, nothing changed) if it is in Domain Admins,
Enterprise Admins or Schema Admins (including nested membership), if it is
the account running the script, or if it is already disabled and already in
the disabled OU.

Accepts pipeline input, for example: Get-Content users.txt | .\Remove-Employee.ps1

.PARAMETER Identity
sAMAccountName of the user (also accepts a DN or other AD identity string).
Accepts pipeline input by value and by property name SamAccountName.

.PARAMETER DisabledOU
Where offboarded accounts are moved.
Default: OU=Disabled Users,OU=CORP,DC=corp,DC=home,DC=arpa

.PARAMETER Ticket
Optional ticket number, appended to the Description as " - ticket <Ticket>".

.EXAMPLE
.\Remove-Employee.ps1 -Identity mlopez -Ticket INC-1042 -WhatIf

Shows every step that would run for mlopez without changing anything.

.EXAMPLE
.\Remove-Employee.ps1 -Identity mlopez -Confirm:$false

Offboards mlopez without the per-step confirmation prompts.

.NOTES
Requires: Windows PowerShell 5.1, the ActiveDirectory module (RSAT), and
rights to modify users and groups and to move objects into the disabled OU.
ConfirmImpact is High, so you are prompted for each step unless you pass
-Confirm:$false.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory, ValueFromPipeline, ValueFromPipelineByPropertyName)]
    [Alias('SamAccountName')]
    [string]$Identity,

    [string]$DisabledOU = 'OU=Disabled Users,OU=CORP,DC=corp,DC=home,DC=arpa',

    [string]$Ticket
)

begin {
    Import-Module ActiveDirectory -ErrorAction Stop

    # Accounts in these groups are never offboarded by this script.
    $protectedGroups = 'Domain Admins', 'Enterprise Admins', 'Schema Admins'

    # Who is running the script (for the audit note and the self-check).
    $currentSam  = $env:USERNAME
    $currentUser = "$env:USERDOMAIN\$env:USERNAME"

    # Random integer in [0, Max) from the cryptographic RNG.
    # Rejecting the biased tail avoids favouring low values (modulo bias).
    function Get-RandomIndex {
        param([System.Security.Cryptography.RandomNumberGenerator]$Rng, [int]$Max)
        $bytes = New-Object byte[] 4
        $limit = [uint32]::MaxValue - ([uint32]::MaxValue % [uint32]$Max)
        do {
            $Rng.GetBytes($bytes)
            $value = [BitConverter]::ToUInt32($bytes, 0)
        } while ($value -ge $limit)
        [int]($value % [uint32]$Max)
    }

    # 24-char password with at least one upper, lower, digit and symbol.
    function New-RandomPassword {
        param([int]$Length = 24)
        $sets = @(
            'ABCDEFGHJKLMNPQRSTUVWXYZ',
            'abcdefghijkmnopqrstuvwxyz',
            '23456789',
            '!@#$%^&*-_=+'
        )
        $all = -join $sets
        $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        try {
            $chars = New-Object System.Collections.Generic.List[char]
            # One guaranteed character from each class...
            foreach ($set in $sets) {
                $chars.Add($set[(Get-RandomIndex $rng $set.Length)])
            }
            # ...then fill the rest from the full pool.
            while ($chars.Count -lt $Length) {
                $chars.Add($all[(Get-RandomIndex $rng $all.Length)])
            }
            # Fisher-Yates shuffle so the guaranteed characters are not always first.
            for ($i = $chars.Count - 1; $i -gt 0; $i--) {
                $j = Get-RandomIndex $rng ($i + 1)
                $tmp = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $tmp
            }
            -join $chars
        }
        finally {
            $rng.Dispose()
        }
    }

    function New-Result {
        param($Sam, $Status, $Groups, $Message)
        [pscustomobject]@{
            SamAccountName = $Sam
            Status         = $Status
            GroupsRemoved  = $Groups
            Message        = $Message
        }
    }
}

process {
    $Identity = "$Identity".Trim()
    if (-not $Identity) { return }   # ignore blank lines from a text file

    $sam = $Identity
    try {
        # Look the user up first; a typo should fail here, not halfway through.
        $user = Get-ADUser -Identity $Identity `
            -Properties Enabled, DistinguishedName, MemberOf -ErrorAction Stop
        $sam = $user.SamAccountName
        $dn  = $user.DistinguishedName

        # --- Safety checks ------------------------------------------------
        if ($sam -eq $currentSam) {
            New-Result $sam 'Error' '' 'Refusing to offboard the account running this script.'
            return
        }

        foreach ($pg in $protectedGroups) {
            try {
                # -Recursive catches nested membership (group inside a group).
                $isMember = Get-ADGroupMember -Identity $pg -Recursive -ErrorAction Stop |
                    Where-Object { $_.SID -eq $user.SID }
            }
            catch {
                continue   # group does not exist in this domain; nothing to check
            }
            if ($isMember) {
                New-Result $sam 'Error' '' "Refusing: account is a member of $pg."
                return
            }
        }

        $inDisabledOU = $dn.EndsWith(",$DisabledOU", [System.StringComparison]::OrdinalIgnoreCase)
        if ((-not $user.Enabled) -and $inDisabledOU) {
            New-Result $sam 'Skipped' '' 'Already offboarded (disabled and in the disabled OU).'
            return
        }

        # The move is the last step; confirm the target exists before changing anything.
        $null = Get-ADOrganizationalUnit -Identity $DisabledOU -ErrorAction Stop

        $done    = 0   # steps actually performed
        $skipped = 0   # steps declined (-WhatIf or "No" at a prompt)

        # --- Step 1: record group memberships (read-only, no prompt) ----------
        # Domain Users is the primary group and cannot be removed, so exclude it.
        $groups = @(Get-ADPrincipalGroupMembership -Identity $user -ErrorAction Stop |
            Where-Object { $_.Name -ne 'Domain Users' })
        $groupNames = @($groups | Sort-Object Name | ForEach-Object { $_.Name })

        # --- Step 2: disable ------------------------------------------------------
        if ($PSCmdlet.ShouldProcess($sam, 'Disable account')) {
            Disable-ADAccount -Identity $dn -ErrorAction Stop
            $done++
        } else { $skipped++ }

        # --- Step 3: reset to a random password nobody knows ---------------------
        # Stops a cached or remembered password from being used. Never printed.
        if ($PSCmdlet.ShouldProcess($sam, 'Reset password to a random value')) {
            $plain  = New-RandomPassword -Length 24
            $secure = ConvertTo-SecureString -String $plain -AsPlainText -Force
            Set-ADAccountPassword -Identity $dn -Reset -NewPassword $secure -ErrorAction Stop
            $plain = $null; $secure = $null
            $done++
        } else { $skipped++ }

        # --- Step 4: remove from each recorded group ----------------------------
        $removed = New-Object System.Collections.Generic.List[string]
        foreach ($g in $groups) {
            if ($PSCmdlet.ShouldProcess($sam, "Remove from group $($g.Name)")) {
                Remove-ADGroupMember -Identity $g -Members $dn -Confirm:$false -ErrorAction Stop
                $removed.Add($g.Name)
                $done++
            } else { $skipped++ }
        }

        # --- Step 5: audit note in the Description -------------------------------
        $groupText = if ($groupNames.Count -gt 0) { $groupNames -join ', ' } else { '(none)' }
        $desc = "Disabled $(Get-Date -Format 'yyyy-MM-dd') by $currentUser - groups: $groupText"
        if ($Ticket) { $desc += " - ticket $Ticket" }
        if ($desc.Length -gt 1024) { $desc = $desc.Substring(0, 1024) }   # AD limit
        if ($PSCmdlet.ShouldProcess($sam, 'Set Description')) {
            Set-ADUser -Identity $dn -Description $desc -ErrorAction Stop
            $done++
        } else { $skipped++ }

        # --- Step 6: move to the disabled OU (last, because the DN changes) ----
        if ($PSCmdlet.ShouldProcess($sam, "Move to $DisabledOU")) {
            Move-ADObject -Identity $dn -TargetPath $DisabledOU -ErrorAction Stop
            $done++
        } else { $skipped++ }

        # --- Result --------------------------------------------------------------
        $removedText = $removed -join '; '
        if ($done -eq 0) {
            New-Result $sam 'WhatIf' ($groupNames -join '; ') `
                "No changes made. Would remove from: $groupText"
        }
        elseif ($skipped -gt 0) {
            New-Result $sam 'Skipped' $removedText `
                "Partly done: $done step(s) performed, $skipped declined."
        }
        else {
            New-Result $sam 'Offboarded' $removedText "Offboarded; moved to $DisabledOU"
        }
    }
    catch {
        # One bad identity must not stop the rest of the pipeline.
        New-Result $sam 'Error' '' $_.Exception.Message
    }
}
