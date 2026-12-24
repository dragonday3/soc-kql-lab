# Pre-registration

This is the plan for the investigations and the rule test, written before any of them was run. It is in force from the git tag `cases-v1`. Any later change goes in the changelog at the end, with the date and the reason, and results made under a changed plan say so.

The plan has four data files. `scripts/prereg.py check` compares them offline with each other, with the catalogue in `data/sources.yml`, and with the hashes in section 3.8:

| File | Content |
|---|---|
| `data/cases.yml` | the cases: files, questions, what counts as found |
| `data/rules.yml` | the 50 rules: source path, hash, event types, fields |
| `queries/rules/` | the 50 rules as KQL, frozen |
| `data/heldout.yml` | the held-out files: hash, labels, event types |

## 1. What was seen before

**splunk/attack_data, the main held-out source for the rules**

- The detection lab ([purple-detection-lab](https://github.com/dragonday3/purple-detection-lab)), where the rules were written, lists its role as "reserve", with the note "Used only to fill technique or benign-data gaps" (`DATA_LICENSES.md`).
- While that lab was being built, the repository was searched for benign Windows recordings at commit `8c0e2c6d6354626494c25c8c76c7dd9ad6d552cb`. None were found (`docs/tooling.md`). So its folder and file names were visible to the author before this project.
- The lab took no files from it: none are in its `data/manifest.yml`, and `data/sources.yml` here compares the hashes of the two projects. That finds byte-identical files only, not the same recording in another format.
- The recordings are public and widely used to test detections, so the public rules and write-ups that informed the lab may have been shaped by them.
- In Phase 0 of this project, one file was read and queried: `T1197/atomic_red_team/windows-sysmon.log`. **T1197 is excluded from every case and every held-out result.** Files labelled T1197 or BITS in the other sources are marked `excluded` in `data/sources.yml` too.
- In Phase 1, folder names, file names and sizes were read to choose candidates, and the candidate files were downloaded to record their size, hash, log type and event dates. No event content was printed or queried by the catalogue script. When the timestamp formats were checked, the first 350 bytes of four files were displayed: `T1021.002/atomic_red_team/windows-security.log`, `T1003.001/atomic_red_team/windows-powershell.log`, `T1003.001/snapattack/snapattack.log` and `malware/conti/inf1/windows-sysmon.log`. That showed the header of the first event in each and, for the first two, the first words of its message.
- Also in Phase 1, a check of event counts printed short fragments of script text (up to 12 characters per line) from `T1059.001/powershell_script_block_logging/sbl_xml.log`, including names of attack tools. That was a mistake. **The file is excluded from every case and every held-out result.**

- In Phase 2, for this plan, every held-out file was parsed and four things were printed: the number of events per log and event ID, the format of the timestamps, the names of the JSON fields, and the label names in the text exports (such as "Logon Type"). No values were printed. The label names were used to write the field mapping in section 3.2.
- Also in Phase 2, the archives of cases C2, C4, C5 and H1 were read by script during the review of this plan. Field names, timestamp formats, some event dates and the number of missing record numbers were printed and, by mistake, three network response-time values from one C5 event. No other event content was printed. Because of that, events are cited by position (section 2.1) and more time field names are accepted.
- The rules had been read in the detection lab before this. None has been run on `splunk/attack_data`, there or here.

**The other sources**

- OTRF/Security-Datasets and EVTX-ATTACK-SAMPLES were development data for the rules. The OTRF files catalogued here are its multi-stage recordings, which are not in the lab's `data/manifest.yml`, but they come from the same authors.
- EVTX-to-MITRE-Attack was the detection lab's held-out set and has been scored.
- None of the three can test those rules again. They may only be used for investigations, with this history stated.

The documentation linked in each case was read while choosing it, including the attacker's commands where the page lists them. For the hands-on case H1 that means the AI assistant has seen the answers. They are not repeated in this repository.

All of these datasets are public and labelled, and the AI assistant has probably seen write-ups of them. The investigations are known-answer exercises.

## 2. Investigations

These are known-answer exercises on public recordings. Cases were chosen from documentation, file names, sizes and dates, not from event content.

Five cases are prepared with the AI assistant. Three (H1 to H3) are reserved for hands-on work. They suit a beginner: common Windows logs and one clear storyline each. H2 and H3 are very small; H1 has more events and needs filtering. Until that work is done, the repository holds no evidence, queries or model answers for them. The file names and the item lists below do give some hints.

### 2.1 Scoring

- An item is **found** when a saved query returns at least one event that shows it, and the report cites that event by file and `EventIndex` (its position, section 3.2), plus the Windows record number if it has one.
- An item is **not found** in every other case. That includes "partly", "probably", and steps that may never have been recorded. The report may explain why, for example that the log type is missing, but the item stays in the total.
- The result per case is "found N of M", with every item listed. No total is given across cases, because the lists differ in length and quality.
- Anything seen that is not on the list goes in a separate section, "Also seen, not scored".
- H1: an item counts as found only if its evidence was written down before the linked page was opened. If the page was opened earlier, the item is listed as "found with help" and not counted.
- H2 and H3: the file names already give the conclusion. The items are scored on showing the evidence for it.
- Dates in the case list come from the catalogue, which counts days as each file writes them. Some files use local time, so a loaded UTC time can fall on the next or previous day.
- ATT&CK techniques come from the documentation where it names them. Otherwise they are this project's own mapping.

<!-- generated by scripts/prereg.py report: start -->

### Case list

| Case | Kind | Files | Events | Recorded | Scored items |
|---|---|---:|---:|---|---:|
| [C1-lockbit-activemq](#c1-lockbit-activemq) | assistant | 3 | 73,513 | 2026-04-24 | 11 |
| [C2-apt29-day1](#c2-apt29-day1) | assistant | 1 | 196,081 | 2020-05-01 | 14 |
| [C3-conti-leak](#c3-conti-leak) | assistant | 3 | 16,669 | 2021-08-10 to 2021-08-17 | 3 |
| [C4-golden-saml](#c4-golden-saml) | assistant | 4 | 52 | 2021-08-02 | 4 |
| [C5-log4shell](#c5-log4shell) | assistant | 5 | 674 | 2022-05-11 to 2022-05-13 | 3 |
| [H1-credential-dump](#h1-credential-dump) | hands-on | 1 | 42,482 | 2023-08-15 | 5 |
| [H2-kerberos-logons](#h2-kerberos-logons) | hands-on | 3 | 148 | 2021-12-02 to 2021-12-03 | 3 |
| [H3-remote-service](#h3-remote-service) | hands-on | 1 | 30 | 2021-04-21 | 3 |

### C1-lockbit-activemq

**ActiveMQ exploit to LockBit ransomware** (assistant). A lab recording of an intrusion that starts at an exposed ActiveMQ server and ends with ransomware.

Files, all from `attack_data` at the commit in `data/sources.yml`:

- `datasets/apt_simulations/ActiveMQ_exploit_Lockbit_Ransomware/windows-powershell.log`
- `datasets/apt_simulations/ActiveMQ_exploit_Lockbit_Ransomware/windows-security.log`
- `datasets/apt_simulations/ActiveMQ_exploit_Lockbit_Ransomware/windows-sysmon.log`

Documentation:

- dataset: https://github.com/splunk/attack_data/tree/5950536c6392deaf5332da997ce41c48f4ac4e05/datasets/apt_simulations/ActiveMQ_exploit_Lockbit_Ransomware
- report: https://thedfirreport.com/2026/02/23/apache-activemq-exploit-leads-to-lockbit-ransomware/

Questions:

1. How did the attacker get code to run on the first server, and which process shows it?
2. How did they get higher privileges and credentials?
3. Which other computers were reached, and how?
4. What was changed to keep access or to hide?
5. When did encryption start, and how long was that after the first malicious event in the recording?

Counts as found:

| Item | What the evidence must show | ATT&CK | From |
|---|---|---|---|
| L1 | The ActiveMQ (Java) process starts a command that downloads a file with CertUtil | T1190, T1105 | report, Initial Access and Execution |
| L2 | The downloaded program runs | T1059.003 | report, Execution |
| L3 | Privileges raised to SYSTEM through a short-lived service (Meterpreter GetSystem) | T1134.001 | report, Privilege Escalation |
| L4 | LSASS memory opened by a process that has no reason to read it | T1003.001 | report, Credential Access |
| L5 | Domain administrators group queried | T1069.002 | report, Discovery |
| L6 | A service with an encoded PowerShell command created on another host | T1021.002, T1569.002 | report, Lateral Movement |
| L7 | RDP allowed through the firewall or its port set by command line | T1562.004, T1021.001 | report, Defense Evasion |
| L8 | AnyDesk installed | T1219 | report, Persistence |
| L9 | Windows event logs cleared | T1070.001 | report, Defense Evasion |
| L10 | Defender settings changed with SystemSettingsAdminFlows.exe | T1562.001 | report, Defense Evasion |
| L11 | The LockBit program runs or its effect on files is visible | T1486 | report, Impact |

Known limits: The dataset says it is based on the report. It does not say which steps were repeated, and all events are from one day while the report covers 19. Steps that were left out will count as not found. There is no System log, so L3 and L8 depend on other logs.

### C2-apt29-day1

**APT29 emulation, day 1** (assistant). MITRE's public emulation plan for its APT29 evaluation, day 1, replayed in a lab and recorded.

Files, all from `otrf` at the commit in `data/sources.yml`:

- `datasets/compound/apt29/day1/apt29_evals_day1_manual.zip`

Documentation:

- dataset: https://github.com/OTRF/Security-Datasets/tree/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/compound/apt29
- plan: https://github.com/mitre-attack/attack-arsenal/tree/201db70f403676cc8ec090035f17d98cf9995244/adversary_emulation/APT29/Emulation_Plan/Day%201

Questions:

1. Which file did the user open, and what did it start?
2. How did the attacker get past User Account Control?
3. Which persistence was set, and did it run later?
4. How was the second computer reached?
5. What was collected, and what was deleted afterwards?

Counts as found:

| Item | What the evidence must show | ATT&CK | From |
|---|---|---|---|
| A1 | A payload whose name is disguised with a right-to-left character is run from the desktop | T1204.002, T1036.002 | plan, step 1.A |
| A2 | The payload starts cmd.exe and PowerShell | T1059.003, T1059.001 | plan, step 1.B |
| A3 | PowerShell collects documents by extension into Draft.Zip | T1119, T1560.001 | plan, step 2.A |
| A4 | sdclt.exe used to bypass User Account Control through a key under HKCU\Software\Classes\Folder | T1548.002 | plan, step 3.B |
| A5 | That registry key removed again | T1112 | plan, step 3.C |
| A6 | sdelete64.exe deletes the payload and archives | T1070.004 | plan, step 4.B |
| A7 | Service javamtsup created | T1543.003 | plan, step 5.A and its readme.txt script |
| A8 | hostui.lnk placed in the Startup folder | T1547.001 | plan, step 5.B and its readme.txt script |
| A9 | A browser password collector run under the name accesschk.exe | T1555.003, T1036.005 | plan, step 6.A |
| A10 | Data copied to a WebDAV share on the attacker's server | T1048 | plan, step 7.B and its psversion.txt script |
| A11 | PsExec64.exe starts a program on the second computer | T1021.002, T1569.002 | plan, step 8.C |
| A12 | Rar.exe makes a password-protected archive on the second computer | T1560.001 | plan, step 9.B |
| A13 | Tools and archives deleted on the second computer | T1070.004 | plan, step 9.C |
| A14 | Service javamtsup runs after the restart | T1543.003 | plan, step 10.A |

Known limits: The plan was written for MITRE's own lab, so names and paths may differ here. The dataset page does not say that every step was run. The recording holds one BITS client event; the BITS rule below applies.

### C3-conti-leak

**Tools from the Conti leak** (assistant). A lab run of tools from the leaked Conti material.

Files, all from `attack_data` at the commit in `data/sources.yml`:

- `datasets/malware/conti/conti_leak/windows-powershell.log`
- `datasets/malware/conti/conti_leak/windows-sysmon.log`
- `datasets/malware/conti/conti_leak/windows-sysmon_7z.log`

Documentation:

- dataset: https://github.com/splunk/attack_data/tree/5950536c6392deaf5332da997ce41c48f4ac4e05/datasets/malware/conti/conti_leak
- detections: https://github.com/splunk/security_content/tree/f6a6e4210c8d88053c8a3d9c0fcadb25db1213ba/detections/endpoint

Questions:

1. Which programs were run, by which account, and from where?
2. Was data prepared to be taken out, and where was it going?
3. Which steps make the computer harder to use or to defend?

Counts as found:

| Item | What the evidence must show | ATT&CK | From |
|---|---|---|---|
| K1 | 7-Zip archives to a network share | T1560.001 | detections, 7zip_commandline_to_smb_share_path.yml, tested on windows-sysmon_7z.log |
| K2 | rundll32.exe locks the workstation | T1218.011 | detections, rundll32_lockworkstation.yml, tested on windows-sysmon.log |
| K3 | msiexec.exe uninstalls an application | T1218.007 | detections, uninstall_app_using_msiexec.yml, tested on windows-sysmon.log |

Known limits: The dataset's own description is one sentence, so the scored items come from the three public detections that name these files as test data. That is a short list, and anything else seen is reported but not scored. The recordings are from 10 and 17 August 2021 and get separate timelines. The folder's windows-security.log is from 2024 and is not used.

### C4-golden-saml

**Forged SAML token to mailbox access** (assistant). An attacker on a federation server steals the token signing certificate, signs in to the cloud as another user and reads mail.

Files, all from `otrf` at the commit in `data/sources.yml`:

- `datasets/compound/GoldenSAMLADFSMailAccess/AADAuditEvents.Zip`
- `datasets/compound/GoldenSAMLADFSMailAccess/Microsoft365DefenderEvents.Zip`
- `datasets/compound/GoldenSAMLADFSMailAccess/OfficeActivityEvents.Zip`
- `datasets/compound/GoldenSAMLADFSMailAccess/WindowsEvents.Zip`

Documentation:

- dataset: https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/compound/_metadata/GoldenSAMLADFSMailAccess.yaml
- lab: https://github.com/Azure/SimuLand/blob/9fa37c31e9ac66ba3cfbf98998e135d2c51a326f/docs/labs/GoldenSAML/README.md

Questions:

1. What was read on the federation server, and by which account?
2. What changed in the cloud directory?
3. Whose mail was read, and through which application?
4. Which step has no evidence in these four files?

Counts as found:

| Item | What the evidence must show | ATT&CK | From |
|---|---|---|---|
| G1 | AD FS configuration read from its database | T1552 | lab, step 1 |
| G2 | AD FS key material (DKM) read from Active Directory | T1552 | lab, step 2 |
| G3 | Cloud activity as the impersonated user | T1606.002, T1078.004 | lab, steps 4 and 5 |
| G4 | Mail read through the Microsoft Graph API | T1114 | lab, step 6 |

Known limits: There are 52 events in total. Decrypting the certificate and signing the token (steps 3 and 4) happen on the attacker's side and may leave no event, so G3 is scored on the sign-in or later activity. The dataset also lists T1098.002, but neither page describes that step, so a change in the cloud directory is reported and not scored.

### C5-log4shell

**Log4Shell on a Java web application** (assistant). One HTTP request makes a vulnerable Log4j application load code from the attacker's server. Two variants were recorded, on 11 and 13 May 2022.

Files, all from `otrf` at the commit in `data/sources.yml`:

- `datasets/compound/Log4Shell/securityauditing_log4shell_cve2021_44228_java_serialized_object.zip`
- `datasets/compound/Log4Shell/syslog_auoms_auditd_log4shell_cve2021_44228_jndi_reference.zip`
- `datasets/compound/Log4Shell/syslog_sysmon_log4shell_cve2021_44228_jndi_reference.zip`
- `datasets/compound/Log4Shell/sysmon_log4shell_cve2021_44228_java_serialized_object.zip`
- `datasets/compound/Log4Shell/vminsights_vmconnection_log4shell_cve2021_44228_jndi_reference.zip`

Documentation:

- dataset: https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/compound/_metadata/Log4Shell.yaml
- lab: https://github.com/Cyb3rWard0g/log4jshell-lab/blob/b5aac686824df9d5f6716c6ff68826c6d5a8659f/research-notes/2021-12-11_01-CVE-2021-44228-simulation.md

Questions:

1. Which process was exploited, and what did it start?
2. Which outside address did it contact, and on which ports?
3. Did the attacker get a shell?
4. How do the two variants differ in the logs?

Counts as found:

| Item | What the evidence must show | ATT&CK | From |
|---|---|---|---|
| J1 | The Java process connects to the attacker's LDAP or HTTP port (1389 or 8888) | T1190 | lab, Initialize Rogue JNDI |
| J2 | The Java process starts a shell or command | T1203 | lab, Start Netcat Listener and Trigger Vulnerability |
| J3 | A reverse shell connects to the attacker's listener (port 443) | T1059 | lab, Start Netcat Listener |

Known limits: Each item needs evidence in at least one variant; results are shown per variant. Ports are from the lab notes and may have been changed for the recording. There is no web server log, so the HTTP request itself is not scored.

### H1-credential-dump

**Credentials taken from a workstation** (hands-on). One workstation, from the first malicious program to stolen credentials.

Files, all from `otrf` at the commit in `data/sources.yml`:

- `datasets/compound/LSASS_campaign_02/metasploit_procdump_lsass_memory_dump.zip`

Documentation:

- dataset: https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/compound/_metadata/LSASS_campaign_02.yaml

Questions:

1. Which user and which computer are affected?
2. What was the first malicious program, and how was it started?
3. What did the attacker look up about the computer and the user?
4. How were the credentials taken, and where was the result saved?
5. Which outside address was contacted?
6. What should be done first to contain this?

Counts as found:

| Item | What the evidence must show | ATT&CK | From |
|---|---|---|---|
| W1 | The malicious program that gave the attacker access, run as the affected user | T1204.002 | dataset, description |
| W2 | The commands used to look up the computer and the user | T1082, T1033 | dataset, simulation steps |
| W3 | The tool that was brought in from outside | T1105 | dataset, simulation steps |
| W4 | The process, command and output file of the credential dump | T1003.001 | dataset, simulation steps |
| W5 | The address and port used to control the computer | T1071.001 | dataset, simulation steps |

Known limits: This is the largest hands-on case, so it needs filtering first. The file name gives away the kind of tool. The linked page contains the full answers, so read it only after writing the report.

### H2-kerberos-logons

**Kerberos logon failures on a domain controller** (hands-on). Three short Security log recordings that look alike at first. The task is to tell them apart.

Files, all from `evtx_to_mitre` at the commit in `data/sources.yml`:

- `TA0006-Credential Access/T1110.xxx-Brut force/ID4768-4771-Kerberos brutforce with non existing users.evtx`
- `TA0006-Credential Access/T1110.xxx-Brut force/ID4768-4771-Kerberos user enumeration (Kerbrute).evtx`
- `TA0006-Credential Access/T1110.xxx-Brut force/ID4771-Kerberos brutforce with valid user.evtx`

Documentation:

- dataset: https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack

Questions:

1. Which accounts were tried in each recording, and from which address?
2. Which result codes appear, and what do they mean?
3. Which accounts exist and which do not, judging only from the logs?
4. Did any attempt succeed?
5. Which of the three would you escalate first, and why?

Counts as found:

| Item | What the evidence must show | ATT&CK | From |
|---|---|---|---|
| U1 | Recording 1: evidence that the accounts tried do not exist | T1110 | dataset, file name |
| U2 | Recording 2: evidence of user enumeration rather than password guessing | T1087.002 | dataset, file name |
| U3 | Recording 3: evidence of password guessing against an account that exists | T1110.001 | dataset, file name |

Known limits: The only documentation is the file names, which give the conclusion but not the evidence. The score is about showing the evidence. The detection lab scored rules on this source, so these files are not new to that project.

### H3-remote-service

**Remote command execution between two computers** (hands-on). One short Security log recording of a remote execution tool. The task is to rebuild the order of events.

Files, all from `evtx_to_mitre` at the commit in `data/sources.yml`:

- `TA0008-Lateral Movement/T1021.002-SMB Windows Admin Shares/ID4688,4697,5140-5145 PSexec remote execution + admin share.evtx`

Documentation:

- dataset: https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack

Questions:

1. Which account was used, and from which address?
2. What was copied to the target, and through which share?
3. What was installed on the target, and what did it run?
4. In which order did this happen?
5. Could this be normal administration? What would you check to decide?

Counts as found:

| Item | What the evidence must show | ATT&CK | From |
|---|---|---|---|
| R1 | Access to an administrative share from another computer | T1021.002 | dataset, file name |
| R2 | The service that was installed | T1569.002 | dataset, file name |
| R3 | The process that ran as a result | T1569.002 | dataset, file name |

Known limits: The file name names the tool and the event IDs. The detection lab scored rules on this source, so this file is not new to that project.

<!-- generated: end -->

## 3. Rules on held-out data

### 3.1 Rules

All 50 Windows rules of [purple-detection-lab](https://github.com/dragonday3/purple-detection-lab) at commit `dacc18db771bc417dad28c212119599e287df98d` (MIT). `data/rules.yml` has the path and sha256 of each. No rule may be changed, added or dropped for this test.

### 3.2 Table and fields

Every event becomes one row, produced by `scripts/events.py`:

```
.create table HeldOut (FileId:string, EventIndex:int, TimeCreated:datetime, Channel:string, Provider_Name:string, EventID:int, Computer:string, EventRecordID:long, EventData:dynamic)
```

- `FileId` is the first 16 characters of the file's sha256. `EventIndex` numbers the events in the order they are read, starting at 0. That is file order, except in the few files that mix XML and text, where all XML events come first.
- `EventData` holds all other fields by their Windows names. If a name repeats inside one event, the first value is kept, as in the detection lab.
- `TimeCreated` keeps 7 digits of a second. The load stops if an event has no readable time. JSON files that give only a local time without a zone are treated like the text exports below.
- Events in the cases use the same columns, in a separate table named `CaseEvents`. The code that opens the case archives is written in Phase 3. It may change how files are opened, not the questions or the scored items.

**Text exports.** A third of the files are, fully or partly, in Splunk's older text format, which has the message text and no field names. The detection lab had no such files, so this mapping is new. `LABELS` in `scripts/events.py` copies the message labels the rules need to the field names Windows uses, for example "Process Command Line" in event 4688 to `CommandLine`. Script text (4104) and the module logging payload (4103) are cut out the same way. `prereg.py check` confirms that every field a rule reads from a text file is mapped, apart from the few that Windows does not write to that event at all (listed as `NOT_IN_EVENT` in the script). Two limits follow, and neither will be patched after the run:
- Windows translates some values when it writes the message: group SIDs, audit policy codes, object types and access rights can appear as words. They are not translated back, so a rule that compares the raw value will miss.
- These times have no time zone. They are stored as if they were UTC and are never put on the same timeline as events from other formats.

### 3.3 Conversion to KQL

`scripts/prereg.py rules` converts the rules with pySigma 1.5.1 and its Kusto backend 1.0.1. The queries in `queries/rules/` are the output, and they are frozen.

- **Two passes, joined with "or".** As in the detection lab, each rule is converted once for Sysmon events and once for Windows audit events. One event that matches both counts once.
- **Difference from the detection lab:** a pass that gives a query with no log named is dropped. It would run the rule on event types it was not written for.
- **All fields are compared as text,** without case, because the values in `EventData` are text.
- **Five registry rules will probably never match on audit events:** `t1098_rid_hijack_registry`, `t1136_local_account_created_registry`, `t1543_service_imagepath_modified_registry`, `t1547_autorun_registry_modified` and `t1562_logging_tampering_registry`. Their Sysmon branch is not affected. The audit branch expects event 4657 to give the operation as words and the value name at the end of the object name. Windows stores a code and keeps the value name apart. The conversion is kept as it is, as in the detection lab, and 4657 still counts as a usable event type for these rules.
- **A missing field is an empty string.** So a "not" condition on a missing field is true. In the detection lab's engine it was unknown, and the event did not match.
- **The three brute-force rules** are written from a template, because the Kusto backend cannot convert Sigma correlation rules. The query sorts by file, group and time, and matches when an event and the ninth event before it in the same group are at most 5 minutes apart. That is a sliding window with 10 or more events. Events with an empty group value form one group. The count returned for these three rules is the number of events that complete a burst, not all events in it, so only "fired or not" is compared with other rules.

These queries only check that the logic works in a real Kusto engine. They are written for this table. They are not Microsoft Sentinel rules.

`scripts/kql-check.js` checks that all 50 parse and name real columns, with Microsoft's own KQL parser, offline, against the table above. Before the test, the queries will also be run on a few made-up events. If that shows a technical fault, such as a query that does not run, it is fixed before the held-out data is loaded, and logged in the changelog.

### 3.4 Held-out files

The exact list is `data/heldout.yml`: every file with the role `rules` in `data/sources.yml`, from `splunk/attack_data` at commit `5950536c6392deaf5332da997ce41c48f4ac4e05`. [docs/rule-coverage.md](docs/rule-coverage.md) has the counts.

Phase 1 left out files in the same folders that were not recognised as Windows event logs, and files over 25 MB, which would be slow to load on a small computer. Some of the large ones are Windows logs. They were cut by size alone, before any content was seen, and are listed under `skipped` in `data/sources.yml`.

### 3.5 Metrics

As in the detection lab, at parent technique level (T1003.001 counts as T1003).

- **Scored pair:** one distinct file with one parent technique it is labelled with.
- **Detected:** at least one rule for that technique returns at least one event from that file.
- **Detection rate (headline):** detected pairs divided by all scored pairs, including files where no rule could work. Also given per technique, and as the plain average over the 13 techniques, because the number of files per technique is very uneven.
- **Second rate, always shown next to the first:** the same, over only the pairs where the file has an event type that a rule for that technique reads. That set is fixed now in `data/heldout.yml`.
- **By format:** both rates for XML, text and JSON files separately, because the text mapping is new.
- **Per-file table:** every pair with the rules that fired, or a reason for the miss, chosen after the run from this list: event type not in the file; no rule for that variant; rule logic did not match; field mapping; parsing problem; query error.
- **Alerts on other techniques:** pairs of rule and file where the rule fires and the file has none of the rule's techniques. They are counted as "cross-technique alerts" and never called false positives.
- The detection lab's own result on its held-out set is shown for comparison, with a note that the data, the engine and the points in section 3.3 differ. Cross-technique counts are not compared: the lab also counted files of techniques that no rule covers, and there are none here.

There is no pass mark. Every number is published whatever it is, and rules are not tuned on this data.

### 3.6 Rules with no hits

Every one of the 50 rules is listed in the results, in one of these groups:

1. **Fired** on its own technique.
2. **Fired only on other techniques.**
3. **No hits:** files with its event type exist, and it matched nothing. The number of such files is shown, in total and with its own technique.
4. **Not tested:** no held-out file has its event type.

Group 4 is never described as a failure or as "no false alarms", and group 3 is never described as proof that a rule is quiet. [docs/rule-coverage.md](docs/rule-coverage.md) already names the rules in group 4, and the rules that can only land in group 2 or 3 because no file of their own technique has the event type.

### 3.7 Runs

- **The first complete run is the result.** Its numbers are the headline and stay the headline.
- Every run is kept with its git commit, time and raw output, including failed and partial ones. None is edited or deleted.
- Before the first run, the loaded row counts are compared with `data/heldout.yml`. Loading faults found at that point are fixed and logged.
- If a query times out or the service fails, it is run again unchanged, and each attempt is logged. If it still fails, it is shown as "error" for that rule. An error counts as not detected and is not called a miss.
- If a fault is found after results were seen, a second run may be shown next to the first, never instead of it:
  - **"after tuning":** a change to a rule, a query, a field mapping or the event reader;
  - **"after harness fix":** a change only to code that scores or counts.

  If it is unclear which applies, "after tuning" is used.
- Event content of held-out files is read only after the first run, to give the reasons for misses.

### 3.8 Frozen files

<!-- hashes: start -->

| File | sha256 |
|---|---|
| `data/cases.yml` | `89e61708a6326fcdbec3dec1848c68a82a2c4bc2303372b4b37704cea75ee672` |
| `data/rules.yml` | `a458acfac6f58f69a1d784834748bc6a8c6dd3f1622534e66471368a90b90a32` |
| `data/heldout.yml` | `5ec6ded8c49f6535d3c695dae788ea0b3124ce3f601417d0d529088ad5dc151e` |
| `scripts/events.py` | `d71048609fbf125b2237c989cd3c6d2f3489a524c1f36eec06bf4603a2a4645e` |
| `queries/rules/` (list of names and hashes) | `60fc8902d3c88f2b45d05461dbef70748211a32a7531ce8478b022867fbc8538` |

<!-- hashes: end -->

## 4. Handling rules

| Situation | Rule |
|---|---|
| **Events with odd dates** (more than 30 days from the file's median date) | Cases: left out of the timeline and out of the evidence, listed separately with their count. Rule test: kept, since no rule uses the date itself; the brute-force rules only use the time between events. |
| **Repeated files** (same sha256 under several paths) | Loaded once. It counts once for each different parent technique it is labelled with, never twice for the same one. An alert is a cross-technique alert only if it matches none of its labels. |
| **BITS events inside a wider case** | T1197 was seen in Phase 0. Such events may stay in the timeline, marked "BITS, not scored". They are never a scored item, never evidence for one, and no result about T1197 is claimed. |
| **Folders with mixed dates** | A folder is not treated as one recording. The rule test scores each file alone. In a case, files share a timeline only if they were recorded on the same dates; otherwise each date gets its own. |
| **The 2024 Conti file** (`malware/conti/conti_leak/windows-security.log`) | Never used: not in the timeline, not as evidence, not in the rule test. The other files in that folder are from 2021. |

Files marked `excluded` in `data/sources.yml` are not loaded at all.

## 5. Limits

- **No false positive rate.** The recordings are of attacks. They hold little normal activity, so they cannot show how often a rule would fire in everyday use.
- **Labels come from the folder names** in `splunk/attack_data`. A file can hold other techniques too, or little of the named one. Labels were not corrected.
- **Not fully independent.** The data is public and widely used to test detections, and section 1 lists what was already known.
- **Not all of the source was used.** Files over 25 MB were left out (section 3.4), so long recordings are under-represented.
- **Files are not independent of each other.** Many come from the same labs and the same tools, so the number of files overstates how varied the data is. No confidence intervals are given.
- **Case results show what was found with known answers.** They do not show how an unknown attack would be handled.
- **"Not found" may mean "not recorded".** The documentation does not always say which steps were run.

## 6. Changelog after `cases-v1`

No frozen file, query, case or rule has been changed.

**2026-12-24, before any case or held-out data was loaded.** The reader and all 50 queries were tested on made-up events (`tests/made_up.py`, results in `evidence/reader-test.json`). Every query fired on every file written to trigger it, and on none of the files written not to.

- *Found:* when a field in `EventData` holds nothing but an ISO date, Kusto rewrites it with seven decimals and a `Z`. For example, `2024-01-01 02:03:04.123` becomes `2024-01-01T02:03:04.1230000Z`. A time with an offset is converted to UTC, and digits after the seventh are dropped. Dates inside longer text are not touched. The first attempts of the test failed only because of this, and those attempts were not kept.
- *Decision:* accepted, not worked around, because it comes from the column type fixed in section 3.2. No rule compares a field with a date. Case reports must not quote such a value as the original spelling.

**2026-12-24, after loading, before any investigation query or rule run.**

- *Correction:* the entry above first said that the rewritten date is always the same moment in UTC. That is wrong for a time without a zone: it gets a `Z` although it may be local time.
- *Added field:* some case files give both a UTC time and local times. `TimeCreated` is the UTC one. The local ones are kept in `EventData`, for example as `EventTime` (added by the loader) and `EventReceivedTime`, and because of the point above they end in `Z` without being UTC. Timelines must use `TimeCreated`.
- *Test extended after a review:* near misses, more branches, and the exact number of matching events per file. All 50 queries passed. The test used its own table, not the loaded data.

**2026-12-24, before any rule was run on held-out data and before any investigation query.**

- *Known reader fault:* in `datasets/attack_techniques/T1003/credential_extraction/logLiveKDFullKernelDump.log`, one event is merged into the event before it. The file holds 24 events in the text format; the reader finds 23. The time line of the sixth event has no AM or PM, so `scripts/events.py` does not see that a new event starts there. The merged event is a 4624, and its text is now part of a 4634 event.
- *Why the row counts did not show it:* `data/sources.yml` and `data/heldout.yml` were made with the same time pattern, so both sides miss the same event. The match in `docs/ingestion.md` is a match against that catalogue. Counting the `LogName=` lines in the raw text files showed the difference. No other held-out file has it.
- *Effect:* at most the result of this one file. A rule that looks for 4624 cannot match the merged event.
- *Decision:* the frozen reader and the counts stay as they are.

**2026-12-24, investigations of C1 to C5.**

- *Queries were not written blind:* the case queries and the first report drafts were written after reading the C1 to C5 files offline, with the same reader and the same pinned files. The queries were then run on the cluster, and the scores come only from that saved output. The cases were always known-answer exercises, but this means that the queries show how to find the evidence, not that they would have found it unseen.
- *How "found" is applied:* some items name an effect, such as "deletes", "uninstalls", "archives" or "copied". For those, a command that asks for the effect is not enough: an event has to show the effect. This reading of section 2.1 was settled after the data had been read, and the review applied it more strictly than the first draft. It was used for all five cases and only lowered scores. K1 and K3 count as not found because of it, and so does A6.
- *Scores that fell after the first run:* A3, K1 and K3 were first counted as found. A3 fell because the log lists what went into Draft.Zip, and no document is among it. The Windows half of J3 is no longer counted, because its command is a download and not a reverse shell; J3 stays found through Linux. No score rose.
- *Queries changed after their first run:* A3, K1, K3 and J3 now ask for the deciding evidence, and what they returned before moved to `A3-near`, `K1-near`, `K3-near` and `J3-near`. `K1-near` also returns connections to file sharing. K2, A10 and A12 return the effect next to the command. L1, L2, L3, L9, L11, G2, G3 and `A9-near` show more fields or more events. The `also` queries of all five cases were changed; the one of C5 now returns less. `dc-logons` (C1) and `addresses` (C3) are new. The first output was replaced and is not kept.
- *Items that turned out badly worded:* A1 says "from the desktop", but the program ran from another folder. A3 says "documents", but the script found only shortcuts. K1 and K3 describe an effect, but the public detections behind them look only at the command. All were kept as registered and scored as written.
- *Not touched:* no file of H1 to H3 was read or queried, and no rule was run on held-out data. No case, item, question or other frozen file was changed.

**2026-12-24, before any rule was run on held-out data.** The code that runs and scores the rules (`scripts/ruletest.py`) was written and tested on made-up results. It settles these details that section 3 leaves open:

- *Files with both XML and text events* (4 files) get their own line in the results by format, so they do not blur the other two.
- *Errors:* a query is tried up to three times, unchanged. If it never gives a result, a missed pair counts as "query error" when that rule reads an event type in the file and no other rule for the technique fired on it. The rule is listed in a fifth group, "Error".
- *Complete and partial runs:* a run is complete when every rule gave a result or failed on all its attempts. If three rules in a row fail on all attempts, the service is taken to be down, the run stops and is kept as partial.
- *One reason per miss:* a file can be missed for several reasons. The table gives the main one. "Event type not in the file" is filled in from `data/heldout.yml`, not by judgement.

**2026-12-24, after the first complete run of the rules.**

- *The run:* all 50 rules ran unchanged and gave a result on the first attempt. There was no partial or failed run. The raw output was committed before any event was read for the reasons of misses, and has not been edited.
- *Reasons for misses:* they were chosen from the events of the missed files, with read-only queries on `HeldOut`. The queries grouped similar events and cut long texts, and these summaries were read, with single events looked up where needed. Large files were searched by keyword and summarised, not read event by event, so a step in them can have been overlooked. No fixed size was set for "large". The output of those queries is not kept in the repository; `data/miss-reasons.yml` has the FileIds and a short description. "No rule for that variant" is used when none of the technique's rules looks for this way of doing it, and "rule logic did not match" when a rule looks for something close but its conditions leave the events out. The line between the two is a judgement: the same kind of action with another program, name or argument than the rule lists counts as "rule logic did not match", and another kind of action or another registry key counts as "no rule for that variant". So does an action seen only in an event type that the matching rule does not read. A field that the log does not have at all also counts as "rule logic did not match"; "field mapping" is kept for a field that is there with a translated value.
- *Files that show no step of the technique:* the list of reasons has no entry for a file whose readable events hold only things like start-up, set-up or unrelated activity. These pairs are given as "rule logic did not match", marked `step_seen: false` and counted separately. They stay in both rates as missed.
- *Reasons changed in review:* the first version had 148 "no rule for that variant", 63 "rule logic did not match" and 3 "field mapping", with 22 pairs that show no step. The review found entries that did not treat similar files alike, and one file wrongly marked as showing no step. The result is 128, 84 and 2, with 25 pairs that show no step. The rates do not depend on these reasons.
- *Code changed after the run:* only the text of the result pages, for that count, for the meaning of the two reasons, for how the events were read and in the sentence about alerts on other techniques. The scoring did not change.
- *Not done:* no rule was changed or tuned, and no later run was made. H1 to H3 were not queried.

**2026-12-24, before any hands-on work on H1 to H3.** The runbook (`docs/runbook.md`) adds three rules to section 2.1. They can only lower a score:

- *Help:* any use of an AI assistant is written down in the report. If help pointed to what to look for, gave a query for the case or explained one of its events, the item is "found with help" and not counted. This extends the rule for the linked page of H1 to all three cases and to all kinds of help. General questions about KQL or event types are written down and have no effect.
- *Order:* the report, queries and results are committed before the scored items are opened.
- *Hints seen before:* the report says which file names, scored items or reports were seen before it was written.

The recordings of H1 to H3 were not read or queried to write the runbook. Its author, an AI assistant, had seen their file names and the scored items, which are in this plan. The practice queries use a C3 recording.
