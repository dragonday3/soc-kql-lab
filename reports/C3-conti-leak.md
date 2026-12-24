# C3: Tools from the Conti leak

**Known-answer exercise on a public lab recording, not a real incident.** Prepared with an AI assistant, which wrote the queries and this report.

**Result: found 1 of 3** registered items. The questions and items were fixed in [PREREG.md](../PREREG.md) before any query was run. The queries were written after the files had been read offline, as the changelog there says.

All times are UTC, from `TimeCreated`. `3e02:97`-style references are the start of the file's `FileId` and the event's `EventIndex`. Passwords, hashes and long encoded text are removed, and addresses are written so they cannot be clicked.

## Summary

Two separate lab runs. On 10 August a firewall port was opened, and a batch file told Windows to uninstall two applications and locked the screen. On 17 August 7-Zip was told to write password-protected archives straight to other computers' administrative shares.

## What happened

On 10 August PowerShell added a firewall rule named "New RDP Port 2330", twice (`d7e5:3253`; `d7e5:11125`). The account Administrator opened C:\Temp\1.bat in an editor (`d7e5:4129`) and later started it from Explorer (`d7e5:11403`). Within the same second it called msiexec twice to uninstall applications (`d7e5:11376`; `d7e5:11334`) and rundll32 to lock the workstation (`d7e5:11322`).

On 17 August 7-Zip ran on two computers. Each time it was told to pack one file into an archive on another computer's C$ share, with a password (`2c7a:112`; `2c7a:700`). No event shows an archive being created there. The two days are separate recordings and nothing in them links one to the other.

## Timeline

### 2021-08-10

| Time (UTC) | Computer | What the event shows | Event |
|---|---|---|---|
| 10:50:21 | win-dc-15 | A firewall rule opens port 2330, named "New RDP Port 2330" | `d7e5:3253` (record 46981) |
| 10:52:24 | win-dc-15 | The batch file 1.bat is opened in Notepad++ | `d7e5:4129` (record 47447) |
| 11:11:13 | win-dc-15 | The same firewall rule is written again | `d7e5:11125` (record 51244) |
| 11:11:19 | win-dc-15 | 1.bat is started from Explorer | `d7e5:11403` (record 51312) |
| 11:11:19 | win-dc-15 | msiexec is told to uninstall a first application | `d7e5:11376` (record 51339) |
| 11:11:19 | win-dc-15 | msiexec is told to uninstall a second application | `d7e5:11334` (record 51381) |
| 11:11:19 | win-dc-15 | rundll32 locks the workstation | `d7e5:11322` (record 51393) |
| 11:11:19 | win-dc-15 | The lock screen program starts | `d7e5:11313` (record 51402) |

### 2021-08-17

| Time (UTC) | Computer | What the event shows | Event |
|---|---|---|---|
| 15:04:37 | win-host-316 | 7-Zip on the first computer is told to write an archive to 10.0.1[.]14 | `2c7a:112` (record 54430) |
| 15:04:37 | win-dc-86 | The receiving computer records a deletion of topsecret.7z | `2c7a:96` (record 74765) |
| 15:06:24 | win-dc-86 | 7-Zip on the domain controller is told to write an archive to 10.0.1[.]15 | `2c7a:700` (record 75039) |
| 15:18:27 | win-dc-86 | The same command with a new archive name | `2c7a:4620` (record 77144) |
| 15:18:35 | win-dc-86 | And once more | `2c7a:4671` (record 77177) |

## Scored items

| Item | What the evidence must show | ATT&CK | Result | Evidence, or why not |
|---|---|---|---|---|
| K1 | 7-Zip archives to a network share | T1560.001 | **Not found** | Partly shown, so not found. The commands name a C$ share, and connections to file sharing are logged within seconds of two of them, but by their own time they were made just before the commands, so they do not prove a copy. No event shows an archive being created. The one file event is a deletion of topsecret.7z on the receiving computer, which may have been an older file. The public detection behind this item looks only at the command. See the query `K1-near`. |
| K2 | rundll32.exe locks the workstation | T1218.011 | **Found** | The command line calls LockWorkStation in user32.dll, and the lock screen program starts within the same second. `d7e5:11322` (record 51393). `d7e5:11313` (record 51402). |
| K3 | msiexec.exe uninstalls an application | T1218.007 | **Not found** | Partly shown, so not found. Two uninstall commands are recorded, but no event shows that anything was removed, and the applications may not have been installed. The public detection behind this item looks only at the command, but the registered wording says that an application is uninstalled. See the query `K3-near`. |

## Evidence

Queries are in [`queries/cases/C3`](../queries/cases/C3), their saved output in [`evidence/cases/C3.json`](../evidence/cases/C3.json). They ran on 2026-12-24 16:11 UTC. The key events, as the queries returned them:

| Event | Shows |
|---|---|
| `d7e5:11322` | `C:\Windows\System32\cmd.exe started as ATTACKRANGE\Administrator: RunDll32.exe user32.dll,LockWorkStation` |
| `d7e5:11313` | `C:\Windows\System32\winlogon.exe started as NT AUTHORITY\SYSTEM: "LogonUI.exe" /flags:0x0 /state0:0xa3a36055 /state1:0x41c64e6d` |

## Answers to the registered questions

1. **Which programs were run, by which account, and from where?** 10 August: cmd.exe, msiexec.exe and rundll32.exe by the domain Administrator on win-dc-15, from C:\Temp\1.bat (`d7e5:11403`). Before that, PowerShell ran a script that adds a firewall rule (`3e02:97`; `3e02:229`); the saved events do not show its account. 17 August: 7z.exe from a command prompt, by the local Administrator on win-host-316 (`2c7a:112`) and the domain Administrator on win-dc-86 (`2c7a:700`).
2. **Was data prepared to be taken out, and where was it going?** It was at least tried. On each of two computers 7-Zip was told to pack one file with a password, onto the C$ share of 10.0.1[.]14 (`2c7a:112`) and of 10.0.1[.]15 (`2c7a:700`). Both are internal addresses. No event shows the finished archives, or data leaving the network.
3. **Which steps make the computer harder to use or to defend?** Opening port 2330 in the firewall (`d7e5:3253`), locking the screen, and trying to uninstall two applications without a prompt. The logs give only the product codes, so it is not shown that they were security tools, or that they were removed.

## Impact

In the lab, small. An open firewall port, two uninstall commands and a lock screen on one domain controller, and 7-Zip commands for one test file on each of two computers. In a live network the same steps by a domain Administrator would mean that the domain is lost.

## Response steps

What a responder would do if this were a live case:

1. Find out who used the Administrator accounts, and reset them.
2. Remove the firewall rule for port 2330 and check for connections to it.
3. Collect C:\Temp\1.bat, and look for the archives on both receiving computers.
4. Look up the two product codes in the software inventory. If they are security tools, install them again and check the gap in protection.
5. Search all computers for archive tools writing to administrative shares.

## Lessons

- An archive program with a network share in its command line is easy to find and rarely normal.
- The password is on the command line. It is readable by defenders, and by anyone else who can read the logs.
- One batch file started the uninstall commands and the lock screen, so its own process start is worth keeping.

## Also seen, not scored

- PowerShell added a firewall rule that allows incoming connections to port 2330, named as an RDP port (`3e02:97`; `d7e5:3253`) (T1562.004).
- The batch file itself, opened in an editor and later run from Explorer (`d7e5:4129`; `d7e5:11403`) (T1059.003).
- The first archive has a delete event on the receiving computer in the same second as the command ran (`2c7a:96`). The process is System, as for any change made over a share. 7-Zip may have replaced a file with the same name.

## Data

| FileId | File | Events | First | Last | Odd dates | BITS client events |
|---|---|---|---|---|---|---|
| `d7e5b728083f9f42` | windows-sysmon.log | 11,535 | 2021-08-10T10:41:40 | 2021-08-10T11:11:40 | 0 | 0 |
| `3e029c83315658ec` | windows-powershell.log | 238 | 2021-08-10T10:50:07 | 2021-08-10T11:11:14 | 0 | 0 |
| `2c7a383fd86573de` | windows-sysmon_7z.log | 4,896 | 2021-08-17T15:04:22 | 2021-08-17T15:19:20 | 0 | 0 |

Odd dates are events more than 30 days from the middle of their file. By the registered rule they would be left out of the timeline and evidence.

## Documentation used

- dataset: https://github.com/splunk/attack_data/tree/5950536c6392deaf5332da997ce41c48f4ac4e05/datasets/malware/conti/conti_leak
- detections: https://github.com/splunk/security_content/tree/f6a6e4210c8d88053c8a3d9c0fcadb25db1213ba/detections/endpoint

Known limits from the plan: The dataset's own description is one sentence, so the scored items come from the three public detections that name these files as test data. That is a short list, and anything else seen is reported but not scored. The recordings are from 10 and 17 August 2021 and get separate timelines. The folder's windows-security.log is from 2024 and is not used.

This page is generated by `scripts/cases.py report`.
