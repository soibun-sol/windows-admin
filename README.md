# windows-admin

PowerShell scripts for everyday Active Directory administration: onboarding, offboarding, and account-hygiene reports. Written and tested in my homelab domain.

**Lab:** a Windows Server 2025 domain controller and a domain-joined Windows 11 workstation, running as VMs on a two-node Proxmox VE cluster. Scripts run from the workstation with RSAT, the way a help desk or sysadmin would work. More about the lab: [keegan-hinton-it.netlify.app](https://keegan-hinton-it.netlify.app).

## Scripts

| Script | What it does | Changes AD? |
|---|---|---|
| [`Test-Setup.ps1`](scripts/Test-Setup.ps1) | Checks the machine is ready: PowerShell version, domain membership, AD module, a DC answers, running as Domain Admin | No |
| [`New-BulkUsers.ps1`](scripts/New-BulkUsers.ps1) | Creates users from a CSV: username from the name, right OU, department group, one temporary password (prompted, never stored), must change at first logon. Skips existing users; one bad row doesn't stop the rest | Yes, supports `-WhatIf` |
| [`Remove-Employee.ps1`](scripts/Remove-Employee.ps1) | Offboarding in one command: record groups, disable, random 24-character password, remove from groups, dated audit note (with ticket number), move to Disabled Users. Refuses admin accounts and the account running it; safe to run twice; accepts pipeline input | Yes, supports `-WhatIf` / `-Confirm` |
| [`Get-StaleAccounts.ps1`](scripts/Get-StaleAccounts.ps1) | Users and computers with no logon in N days, optional CSV export. Never-used accounts are judged by creation date so new hires aren't flagged | No |
| [`Get-LockoutReport.ps1`](scripts/Get-LockoutReport.ps1) | Who is locked out and which computer each lockout came from (Event ID 4740 on the PDC emulator, read over PowerShell remoting) | No |

Every script has built-in help: `Get-Help .\scripts\<name>.ps1 -Full`

## Example

```powershell
# Preview, then create three new hires from a CSV
.\scripts\New-BulkUsers.ps1 -CsvPath .\examples\new-users.csv -WhatIf
.\scripts\New-BulkUsers.ps1 -CsvPath .\examples\new-users.csv

# Offboard someone, with the ticket number in the audit note
.\scripts\Remove-Employee.ps1 -Identity nbrooks -Ticket INC-1001 -WhatIf
.\scripts\Remove-Employee.ps1 -Identity nbrooks -Ticket INC-1001 -Confirm:$false

# Where are the bad passwords coming from?
.\scripts\Get-LockoutReport.ps1 | Format-Table SamAccountName, LockedOutNow, LastLockout, CallerComputer
```

Lockout report output from the lab:

```
SamAccountName LockedOutNow LastLockout           CallerComputer LockoutEvents
-------------- ------------ -----------           -------------- -------------
ohaddad                True 12/19/2026 7:47:55 PM CLIENT01                   1
```

## Design choices

- **Preview before change.** Anything that modifies AD uses `SupportsShouldProcess`, so `-WhatIf` shows every step first. Offboarding is marked high-impact and asks before each step unless `-Confirm:$false`.
- **Guard rails.** Offboarding refuses members of Domain Admins, Enterprise Admins and Schema Admins (including nested membership) and the account running the script.
- **No secrets.** Passwords are prompted as secure strings or generated and never printed. Nothing sensitive is stored in the repo, and script output (CSV, logs) is git-ignored.
- **Per-item errors.** One bad CSV row or username is reported and the rest carry on. Every script returns objects, so output can be piped to `Format-Table` or `Export-Csv`.
- **Know the data.** Stale-account checks use `lastLogonTimestamp` because it replicates between DCs; it can lag by days, which is fine for 30+ day reports but not for "did they log in today".

## Running them

On a domain-joined machine with RSAT, as a Domain Admin:

```powershell
git clone https://github.com/soibun-sol/windows-admin.git C:\Scripts\windows-admin
cd C:\Scripts\windows-admin
Set-ExecutionPolicy RemoteSigned -Scope LocalMachine   # scripts are unsigned
.\scripts\Test-Setup.ps1
```

Defaults (`corp.home.arpa`, `OU=CORP`, `GG-<Department>` groups) are lab values; each script takes them as parameters.

## License

MIT. See [LICENSE](LICENSE).
