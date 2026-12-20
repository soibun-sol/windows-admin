# windows-admin

PowerShell scripts for everyday Active Directory administration, written and tested in my homelab domain (`corp.home.arpa`: a Windows Server 2025 domain controller and a domain-joined Windows 11 workstation on Proxmox).

Each script uses the ActiveDirectory module (RSAT), has comment-based help (`Get-Help .\scripts\<name>.ps1 -Full`), and supports `-WhatIf` wherever it changes anything.

## Scripts

| Script | What it does | Status |
|---|---|---|
| `Test-Setup.ps1` | Checks that the machine is ready to run the other scripts (domain, RSAT, permissions) | ✅ |
| `New-BulkUsers.ps1` | Creates users from a CSV: right OU, department group, temporary password, must change at first logon. Skips existing users; one bad row doesn't stop the rest | ✅ |
| `Remove-Employee.ps1` | Offboarding checklist in one command: disable, random password, remove groups, audit note, move to Disabled Users. Refuses admin accounts and your own account; accepts pipeline input | ✅ |
| `Get-StaleAccounts.ps1` | Users and computers with no logon in N days (uses the replicated `lastLogonTimestamp`; never-used accounts judged by creation date), optional CSV export. Read-only | ✅ |
| `Get-LockoutReport.ps1` | Locked-out accounts and the computer each lockout came from (Event ID 4740 on the PDC emulator, read over PowerShell remoting). Read-only | ✅ |

## Running them

On a domain-joined machine with RSAT installed, from an admin account:

```powershell
git clone https://github.com/soibun-sol/windows-admin.git C:\Scripts\windows-admin
cd C:\Scripts\windows-admin
.\scripts\Test-Setup.ps1
```

Scripts are unsigned, so the execution policy must allow local scripts (`RemoteSigned`).

Always preview first:

```powershell
.\scripts\New-BulkUsers.ps1 -CsvPath .\examples\new-users.csv -WhatIf
.\scripts\Remove-Employee.ps1 -Identity nbrooks -Ticket INC-1001 -WhatIf
```

## Notes

- Built against a lab domain. Names like `corp.home.arpa`, `OU=CORP` and `GG-Sales` are lab values; scripts take them as parameters.
- No passwords or secrets are stored in this repo. Scripts prompt for anything sensitive.
