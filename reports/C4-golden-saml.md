# C4: Forged SAML token to mailbox access

**Known-answer exercise on a public lab recording, not a real incident.** Prepared with an AI assistant, which wrote the queries and this report.

**Result: found 4 of 4** registered items. The questions and items were fixed in [PREREG.md](../PREREG.md) before any query was run. The queries were written after the files had been read offline, as the changelog there says.

All times are UTC, from `TimeCreated`. `693a:6`-style references are the start of the file's `FileId` and the event's `EventIndex`. Passwords, hashes and long encoded text are removed, and addresses are written so they cannot be clicked.

## Summary

From the federation server ADFS01, the account wardog read the AD FS settings and the key that protects its signing certificate. Later, changes were made in the cloud directory as the user pgustavo, and that user's mailbox was read through an application. The step in between, forging the token, leaves no event in these files.

## What happened

PowerShell on ADFS01 connected to the pipe of the AD FS database (`d5ed:15`), and the database audit shows wardog reading the service settings (`d5ed:12`). Minutes later the same account searched Active Directory for the AD FS container (`693a:0`), and the domain controller recorded reads of the thumbnailPhoto attribute, where AD FS keeps the key (`d5ed:13`).

From 13:25:12 the cloud audit log shows pgustavo updating the application SimuLandApp (`c45f:2`), granting an application the permission to read and write mail (`c45f:3`), and adding a secret to SimuLandApp (`c45f:0`). At 13:32:07 the mailbox of pgustavo was read through Microsoft Graph (`0348:0`).

## Timeline

### 2021-08-02

| Time (UTC) | Computer | What the event shows | Event |
|---|---|---|---|
| 13:05:32 | ADFS01 | PowerShell opens the pipe of the AD FS database | `d5ed:15` |
| 13:05:33 | ADFS01 | wardog reads the AD FS service settings | `d5ed:12` |
| 13:08:18 | not given | Directory replication as pgustavo is reported | `693a:6` |
| 13:11:39 | DC01 | The domain controller records a read of the key attribute | `d5ed:13` |
| 13:11:39 | not given | wardog searches the AD FS container in Active Directory | `693a:0` |
| 13:13:02 | not given | Directory replication as pgustavo is reported again | `693a:5` |
| 13:15:30 | not given | wardog searches for members of Domain Admins | `693a:4` |
| 13:25:12 | not given | Cloud directory: pgustavo updates SimuLandApp | `c45f:2` |
| 13:27:20 | not given | Cloud directory: pgustavo grants the delegated permission Mail.ReadWrite | `c45f:3` |
| 13:29:25 | not given | Cloud directory: pgustavo adds a secret to SimuLandApp | `c45f:0` |
| 13:32:07 | not given | The mailbox of pgustavo is read through Microsoft Graph | `0348:0` |

## Scored items

| Item | What the evidence must show | ATT&CK | Result | Evidence, or why not |
|---|---|---|---|---|
| G1 | AD FS configuration read from its database | T1552 | **Found** | The audited statement selects ServiceSettingsData from the AD FS configuration database. `d5ed:12`. `d5ed:15`. |
| G2 | AD FS key material (DKM) read from Active Directory | T1552 | **Found** | The LDAP searches name the AD FS container, one of them asking for the object by its ID. The domain controller records wardog reading the attribute that holds the key from the object with that same ID. `693a:1`. `693a:3`. `d5ed:13`. `d5ed:19`. |
| G3 | Cloud activity as the impersonated user | T1606.002, T1078.004 | **Found** | Three kinds of change by pgustavo. As the plan says, this shows activity as that user, not that the token was forged. `c45f:2`. `c45f:3`. `c45f:0`. |
| G4 | Mail read through the Microsoft Graph API | T1114 | **Found** | MailItemsAccessed by a REST client, with the application ID of Microsoft Graph. `0348:0`. |

## Evidence

Queries are in [`queries/cases/C4`](../queries/cases/C4), their saved output in [`evidence/cases/C4.json`](../evidence/cases/C4.json). They ran on 2026-12-24 16:08 UTC. The key events, as the queries returned them:

| Event | Shows |
|---|---|
| `d5ed:12` | `SIMULANDLABS\wardog: SELECT ServiceSettingsData from IdentityServerPolicy.ServiceSettings in AdfsConfigurationV4` |
| `d5ed:15` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -> pipe \MICROSOFT##WID\tsql\query` |
| `693a:1` | `wardog (powershell.exe on adfs01.simulandlabs.com) LDAP search in CN=ADFS,CN=Microsoft,CN=Program Data, filter (&(objectclass=contact)(!name=CryptoPolicy)(ThumbnailPhoto=*))` |
| `693a:3` | `wardog (powershell.exe on adfs01.simulandlabs.com) LDAP search in CN=ADFS,CN=Microsoft,CN=Program Data, filter (l=9736f74f-fd37-4b02-80e8-8120a72ad6c2)` |
| `d5ed:13` | `wardog read thumbnailPhoto of object %{9736f74f-fd37-4b02-80e8-8120a72ad6c2}` |
| `d5ed:19` | `wardog read thumbnailPhoto of object %{9736f74f-fd37-4b02-80e8-8120a72ad6c2}` |
| `c45f:2` | `pgustavo: Update application (SimuLandApp), success` |
| `c45f:3` | `pgustavo: Add delegated permission grant (application not named, permissions now User.Read Mail.ReadWrite on Microsoft Graph), success` |
| `c45f:0` | `pgustavo: Update application – Certificates and secrets management (SimuLandApp), success` |
| `0348:0` | `MailItemsAccessed in the mailbox of pgustavo, Client=REST;; AppId 00000003-0000-0000-c000-000000000000, Succeeded` |

## Answers to the registered questions

1. **What was read on the federation server, and by which account?** The AD FS service settings in the configuration database and the key attribute in Active Directory, both by wardog using PowerShell on ADFS01 (`d5ed:12`; `d5ed:13`).
2. **What changed in the cloud directory?** Three changes, all by pgustavo. The application SimuLandApp was updated (`c45f:2`). A delegated permission grant on Microsoft Graph became User.Read and Mail.ReadWrite (`c45f:3`); the record does not name the application, but the time and order suggest SimuLandApp. A new secret was added to SimuLandApp (`c45f:0`).
3. **Whose mail was read, and through which application?** The mail of pgustavo, through Microsoft Graph (`0348:0`). The Defender record names SimuLandApp as the actor (`693a:7`).
4. **Which step has no evidence in these four files?** Decrypting the certificate and signing the token. There is also no cloud sign-in record in the four files, so no event links the stolen key to the cloud activity. The account pgustavo had already been used from ADFS01 for directory replication (`693a:6`).

## Impact

In the lab, the token signing key has to be treated as stolen. With it an attacker can sign in to the cloud as any federated user, without a password and without the federation server seeing it. One mailbox was read. The new secret could help an attacker to keep access.

## Response steps

What a responder would do if this were a live case:

1. Replace the AD FS token signing certificate twice, so that the old one is no longer accepted, and replace the DKM key.
2. Remove the new secret from SimuLandApp and the new permission, and review all applications for recent secrets.
3. Revoke the sessions of pgustavo and reset the accounts wardog and pgustavo.
4. Isolate ADFS01 and treat it with the same care as a domain controller.
5. List the messages that were read from the mailbox audit log and tell the mailbox owner.

## Lessons

- The theft was visible on premises: database auditing on AD FS and object access auditing on the DKM container each caught it.
- Those two audits are off by default and have to be set up.
- A new secret on an application is a quiet way to keep access and deserves its own alert.
- Comparing cloud sign-ins with AD FS logs would show tokens that AD FS never issued. These files do not hold the sign-ins.

## Also seen, not scored

- Defender reports directory replication from ADFS01 under pgustavo (`693a:6`; `693a:5`) (T1003.006). It was not registered as an item. The lab's detail pages describe replication as another way to read the key, and as preparation for a remote export of the settings.
- A search for members of Domain Admins by wardog (`693a:4`) (T1069.002).
- The new secret on the application (`c45f:0`) (T1098.001).
- AD FS audit events with the account adfsadmin (`d5ed:1`), less than a second after a connection to port 80 on ADFS01 (`d5ed:16`). This fits the lab's variation that exports the settings remotely, but the files do not prove it.

## Data

| FileId | File | Events | First | Last | Odd dates | BITS client events |
|---|---|---|---|---|---|---|
| `d5ed3b0b8040ec2f` | WindowsEvents.Zip | 38 | 2021-08-02T13:05:32 | 2021-08-02T13:32:54 | 0 | 0 |
| `693a86732e0762c7` | Microsoft365DefenderEvents.Zip | 9 | 2021-08-02T13:08:18 | 2021-08-02T13:32:07 | 0 | 0 |
| `c45f9b67de7ac1ee` | AADAuditEvents.Zip | 4 | 2021-08-02T13:25:12 | 2021-08-02T13:29:25 | 0 | 0 |
| `0348e0df9231aa31` | OfficeActivityEvents.Zip | 1 | 2021-08-02T13:32:07 | 2021-08-02T13:32:07 | 0 | 0 |

Odd dates are events more than 30 days from the middle of their file. By the registered rule they would be left out of the timeline and evidence.

## Documentation used

- dataset: https://github.com/OTRF/Security-Datasets/blob/d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/compound/_metadata/GoldenSAMLADFSMailAccess.yaml
- lab: https://github.com/Azure/SimuLand/blob/9fa37c31e9ac66ba3cfbf98998e135d2c51a326f/docs/labs/GoldenSAML/README.md

Known limits from the plan: There are 52 events in total. Decrypting the certificate and signing the token (steps 3 and 4) happen on the attacker's side and may leave no event, so G3 is scored on the sign-in or later activity. The dataset also lists T1098.002, but neither page describes that step, so a change in the cloud directory is reported and not scored.

This page is generated by `scripts/cases.py report`.
