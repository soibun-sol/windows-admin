<#
.SYNOPSIS
Creates Active Directory users in bulk from a CSV file.

.DESCRIPTION
Reads a CSV with the columns FirstName, LastName, Department and Title and,
for each row, creates an enabled user in OU=<Department> under the base OU
and adds the user to the matching department group (GG-<Department>).

The username (sAMAccountName) is the first initial plus the last name,
lowercase, letters only (Maria Lopez becomes mlopez). The UPN is
<sam>@<UpnSuffix>.

You are prompted ONCE for a temporary password (hidden input). Every new
user gets that password and must change it at next logon. There is no
plaintext password parameter on purpose, so the password never lands in
shell history or a script file.

Rows that fail are recorded and the script carries on with the next row.
Existing users are skipped, never modified.

.PARAMETER CsvPath
Path to the CSV file. Must exist. Columns: FirstName, LastName, Department, Title.

.PARAMETER BaseOU
Distinguished name of the OU that holds the department OUs.
Default: OU=Staff,OU=CORP,DC=corp,DC=home,DC=arpa

.PARAMETER UpnSuffix
Domain part of the UserPrincipalName. Default: corp.home.arpa

.PARAMETER GroupPrefix
Prefix for the department group name. Default: GG-  (so Sales -> GG-Sales)

.EXAMPLE
.\New-BulkUsers.ps1 -CsvPath ..\examples\new-users.csv -WhatIf

Dry run. Shows what would be created without changing AD. No password prompt.

.EXAMPLE
.\New-BulkUsers.ps1 -CsvPath C:\Scripts\new-users.csv | Format-Table -AutoSize

Creates the users (prompts once for a temporary password) and shows the results.

.NOTES
Requires: Windows PowerShell 5.1, the ActiveDirectory module (RSAT), and
rights to create users in the target OUs and edit the GG-* groups.
The default domain policy needs a complex password of 7+ characters; a
password that fails is reported per row as a password policy error.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateScript({
        if (Test-Path -LiteralPath $_ -PathType Leaf) { $true }
        else { throw "CSV file not found: $_" }
    })]
    [string]$CsvPath,

    [string]$BaseOU = 'OU=Staff,OU=CORP,DC=corp,DC=home,DC=arpa',

    [string]$UpnSuffix = 'corp.home.arpa',

    [string]$GroupPrefix = 'GG-'
)

# Stop early with a clear error if the AD module is missing.
Import-Module ActiveDirectory -ErrorAction Stop

# --- Temporary password -------------------------------------------------
# Ask once, as a SecureString (never echoed, never stored as plain text).
# With -WhatIf nothing is created, so skip the prompt and use a dummy value.
if ($WhatIfPreference) {
    $securePassword = ConvertTo-SecureString -String 'WhatIf-Dummy-1!' -AsPlainText -Force
}
else {
    $securePassword = Read-Host -Prompt 'Enter temporary password for new users' -AsSecureString
}

# --- Helper: build one output object ------------------------------------
function New-Result {
    param($Sam, $Name, $Department, $Status, $Message)
    [pscustomobject]@{
        SamAccountName = $Sam
        Name           = $Name
        Department     = $Department
        Status         = $Status
        Message        = $Message
    }
}

# --- Read the CSV and check the header ----------------------------------
$rows = @(Import-Csv -LiteralPath $CsvPath)
if ($rows.Count -eq 0) {
    Write-Warning "The CSV has no data rows: $CsvPath"
    return
}

# Fail fast if a column is missing, rather than erroring on every row.
$needed  = 'FirstName', 'LastName', 'Department', 'Title'
$columns = $rows[0].PSObject.Properties.Name
$missing = $needed | Where-Object { $columns -notcontains $_ }
if ($missing) {
    throw "CSV is missing column(s): $($missing -join ', ')"
}

$results = New-Object System.Collections.Generic.List[object]

foreach ($row in $rows) {
    # Trim every value; a null cell becomes an empty string.
    $first = "$($row.FirstName)".Trim()
    $last  = "$($row.LastName)".Trim()
    $dept  = "$($row.Department)".Trim()
    $title = "$($row.Title)".Trim()
    $name  = "$first $last".Trim()
    $sam   = ''

    try {
        # 1) Required fields
        if (-not $first -or -not $last -or -not $dept -or -not $title) {
            $results.Add((New-Result $sam $name $dept 'Error' `
                'Missing required value (FirstName, LastName, Department, Title)'))
            continue
        }

        # Letters/spaces only keeps odd characters out of the AD filters below.
        if ($dept -notmatch '^[A-Za-z ]+$') {
            $results.Add((New-Result $sam $name $dept 'Error' `
                "Invalid Department value '$dept'"))
            continue
        }

        # 2) Build sAMAccountName: first initial + last name, lowercase, letters only.
        $sam = ($first.Substring(0, 1) + $last).ToLower() -replace '[^a-z]', ''
        if ($sam.Length -lt 2) {
            $results.Add((New-Result $sam $name $dept 'Error' `
                'Could not build a username from the name'))
            continue
        }
        # sAMAccountName is limited to 20 characters.
        if ($sam.Length -gt 20) { $sam = $sam.Substring(0, 20) }

        # 3) Skip if the user already exists (safe: $sam is letters only).
        $existing = Get-ADUser -Filter "SamAccountName -eq '$sam'" -ErrorAction Stop
        if ($existing) {
            Write-Warning "User '$sam' already exists - skipping $name"
            $results.Add((New-Result $sam $name $dept 'Skipped - exists' `
                "Account $sam already exists"))
            continue
        }

        # 4) The target OU must exist, otherwise New-ADUser fails with a vague error.
        $targetOU = "OU=$dept,$BaseOU"
        try {
            $null = Get-ADOrganizationalUnit -Identity $targetOU -ErrorAction Stop
        }
        catch {
            $results.Add((New-Result $sam $name $dept 'Error' `
                "Target OU not found: $targetOU"))
            continue
        }

        # 5) The department group must exist too.
        $groupName = "$GroupPrefix$dept"
        $group = Get-ADGroup -Filter "Name -eq '$groupName'" -ErrorAction Stop
        if (-not $group) {
            $results.Add((New-Result $sam $name $dept 'Error' `
                "Group not found: $groupName"))
            continue
        }

        # 6) Create the user. ShouldProcess returns $false under -WhatIf.
        $upn = "$sam@$UpnSuffix"
        if ($PSCmdlet.ShouldProcess("$sam ($name) in $targetOU", 'Create AD user')) {
            try {
                New-ADUser -Name $name `
                    -GivenName $first `
                    -Surname $last `
                    -SamAccountName $sam `
                    -UserPrincipalName $upn `
                    -DisplayName $name `
                    -Department $dept `
                    -Title $title `
                    -Path $targetOU `
                    -AccountPassword $securePassword `
                    -ChangePasswordAtLogon $true `
                    -Enabled $true `
                    -ErrorAction Stop
            }
            catch {
                # Report a password-policy failure in plain words.
                if ($_.Exception.GetType().Name -eq 'ADPasswordComplexityException') {
                    $results.Add((New-Result $sam $name $dept 'Error' `
                        ('Password rejected by domain policy (min 7 chars, complexity, no part of the name). ' +
                        'AD may have created the account DISABLED with no password: fix with ' +
                        'Set-ADAccountPassword -Reset + Enable-ADAccount, or delete it and rerun.')))
                    continue
                }
                throw   # anything else is handled by the outer catch
            }

            # 7) Add to the department group (separate ShouldProcess).
            if ($PSCmdlet.ShouldProcess("$sam -> $groupName", 'Add to group')) {
                try {
                    Add-ADGroupMember -Identity $group -Members $sam -ErrorAction Stop
                }
                catch {
                    # The user exists now, so say so; do not hide it.
                    $results.Add((New-Result $sam $name $dept 'Error' `
                        "User created but adding to $groupName failed: $($_.Exception.Message)"))
                    continue
                }
            }
            $results.Add((New-Result $sam $name $dept 'Created' `
                "Created in $targetOU, member of $groupName"))
        }
        else {
            $results.Add((New-Result $sam $name $dept 'WhatIf' `
                "Would create in $targetOU and add to $groupName"))
        }
    }
    catch {
        # Any unexpected failure on this row: record it and move on.
        $results.Add((New-Result $sam $name $dept 'Error' $_.Exception.Message))
    }
}

# Send the per-row results down the pipeline.
$results

# One-line summary, e.g. "Summary: Created=2, Error=1".
$summary = $results | Group-Object Status | Sort-Object Name |
    ForEach-Object { '{0}={1}' -f $_.Name, $_.Count }
Write-Host ("Summary: " + ($summary -join ', '))
