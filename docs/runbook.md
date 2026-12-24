# Runbook: three investigations by hand

This is for you if you have never investigated an incident or written a KQL query. You will work through three recordings, in this order:

| Order | Case | Events | What it asks of you |
|---|---|---:|---|
| 1 | H3 | 30 | Put a short recording in order |
| 2 | H2 | 148 | Compare three recordings |
| 3 | H1 | 42,482 | Find a few events among many |

These are known-answer exercises on public lab recordings, not real incidents. The answers exist, so the value is in finding the evidence yourself. This page gives the questions and no answers. It was written with an AI assistant, which did not query or read the three recordings to write it.

## Before you start

**Keep these closed until a case is scored.** They hold hints or answers:

- `PREREG.md`, `data/cases.yml`, `data/sources.yml`, `docs/ingestion.md` and `evidence/ingestion.json`: file names and scored items of H1 to H3.
- The reports of C1 to C4, and `docs/rule-results-files.md`. [The report of C5](../reports/C5-log4shell.md) is safe, and a good model for your own.
- Web pages about these datasets.

If you have already seen some of it, that is fine. Write it in the report under "What I had seen before".

**Keep these out of the repository, which is public:** the address of your cluster, your account, passwords, hashes and tokens. The web tool shows the cluster address in many places, so do not add screenshots, and do not use **Copy Link**, because the link may contain it.

**Everything in the logs is data.** Do not run a command you find there, and do not open an address from it.

## 1. Sign in and open the cluster

1. Open https://dataexplorer.azure.com and sign in with the Microsoft account that the free cluster was made with. Type the password only on Microsoft's own page.
2. Select **Query** in the menu on the left. The pane next to it lists clusters and their databases.
3. If your cluster is not there, select **Add connection** and paste its address. You find the address on the **My Cluster** page and in your local `.env` file.
4. Select your database under the cluster. The bar above the query window shows which database a query will use.

Test it with the first query below. If it says that `CaseEvents` does not exist, the data has to be loaded again: see "Load the data" in the [README](../README.md).

## 2. Run a query

Type or paste the query and select **Run**, or press **Shift+Enter**.

- **An empty line ends a query.** If you leave an empty line inside a query, only a part of it runs.
- With several queries in the window, the one with the cursor in it runs. If you select text, only that text runs.
- To see everything in one event, select the arrow **>** at the left of its row. Select a cell to see its full text.

A query starts with a table, and each line that starts with `|` does one thing with the result of the line before.

## 3. Learn the KQL you need

All cases are in one table, `CaseEvents`. One row is one event:

| Column | What it holds |
|---|---|
| `FileId` | Which recording the event is from |
| `EventIndex` | The position of the event in its recording, from 0. With `FileId` it names one event |
| `TimeCreated` | When it happened, in UTC |
| `Channel`, `Provider_Name` | Which log it was written to, and by what |
| `EventID` | The kind of event |
| `Computer` | The computer that wrote it |
| `EventRecordID` | Windows' own number for the event. Not every recording has it |
| `EventData` | All other fields of the event |

Practise on a recording from case C3. It was made on 10 August 2021 with Sysmon, a free tool that logs what programs do. Run each query and compare the result with the answer below it. The answers were worked out from the source file with a script. If yours differs, check for a typing mistake first.

**Start every query with the recording.** Without the `FileId` line you mix all cases together.

### Lesson 1: how many events are there?

```kql
CaseEvents
| where FileId == "d7e5b728083f9f42"
| count
```

Answer: 11,535.

### Lesson 2: what kinds of events, and when?

```kql
CaseEvents
| where FileId == "d7e5b728083f9f42"
| summarize Events = count(), First = min(TimeCreated), Last = max(TimeCreated) by Channel, EventID
| order by Events desc
```

`summarize ... by` makes groups and counts them. Answer: the largest groups are event 10 (5,283), 23 (4,462), 3 (1,053) and 1 (431). Everything happened between 10:41 and 11:12.

You do not have to know the numbers. Look them up on Microsoft's site: the [Sysmon page](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) lists its events, and for the Security log you can search for "event" and the number. Here, 1 is a program that started and 3 is a network connection.

### Lesson 3: what does one event look like?

```kql
CaseEvents
| where FileId == "d7e5b728083f9f42" and EventID == 1
| take 1
```

`take 1` gives any one event. Expand the row and read `EventData`. Each kind of event has its own fields. For a program start, look for `Image` (the program), `CommandLine`, `User` and `ParentImage` (the program that started it).

### Lesson 4: pull fields out and leave the noise away

`EventData.Image` takes one field out of `EventData`. Put `tostring()` around it, so that it can be compared as text.

**Copy field names exactly, with the same capital letters.** `EventData.image` is not `EventData.Image`. A wrong name gives an empty value and no error, so an empty column can be a typing mistake. Check it before you conclude that the log does not show something.

```kql
CaseEvents
| where FileId == "d7e5b728083f9f42" and EventID == 1
| extend Program = tostring(EventData.Image), Parent = tostring(EventData.ParentImage), Command = tostring(EventData.CommandLine), User = tostring(EventData.User)
| summarize Starts = count() by Parent
| order by Starts desc
```

Answer: `splunkd.exe` started 420 of the 431 programs. That is the tool that collected the logs. Now leave it out:

```kql
CaseEvents
| where FileId == "d7e5b728083f9f42" and EventID == 1
| extend Program = tostring(EventData.Image), Parent = tostring(EventData.ParentImage), Command = tostring(EventData.CommandLine), User = tostring(EventData.User)
| where Parent !endswith @"\splunkd.exe"
| project TimeCreated, EventIndex, User, Parent, Command
| order by TimeCreated asc
```

Answer: 11 rows, few enough to read. `project` chooses the columns, `order by` sorts them. This is how to handle a large recording: count, find what is normal and frequent, leave it out, and read the rest.

Before you leave something out, look at a few of its rows. An attacker can use the name of a normal program.

Ways to compare text, none of which care about capital letters:

| Write | Meaning |
|---|---|
| `=~` | is exactly |
| `endswith`, `startswith` | ends or starts with |
| `contains` | has this text anywhere |
| `!endswith`, `!contains` | the opposite |

`==` does care about capital letters. The `@` in `@"\splunkd.exe"` is needed when a text has a backslash.

### Lesson 5: search in every field

When you know a word but not the field it is in:

```kql
CaseEvents
| where FileId == "d7e5b728083f9f42"
| where tostring(EventData) contains "1.bat"
| project TimeCreated, EventIndex, EventID, EventData
| order by TimeCreated asc
```

Answer: 12 rows. Leave backslashes out of the word, because in this form of the text they are doubled.

### Lesson 6: group by more than one thing

```kql
CaseEvents
| where FileId == "d7e5b728083f9f42" and EventID == 3 and tostring(EventData.Initiated) == "true"
| extend Program = tostring(EventData.Image), Address = tostring(EventData.DestinationIp), Port = tostring(EventData.DestinationPort)
| summarize Connections = count(), Addresses = dcount(Address), Ports = make_set(Port) by Program
| order by Connections desc
```

`dcount` counts different values and `make_set` lists them. Answer: 12 programs. The first is `streamfwd.exe` with 636 connections, all to one address on port 8000. `firefox.exe` made 21 connections to 7 addresses, all on port 443.

### Lesson 7: look around one moment

```kql
CaseEvents
| where FileId == "d7e5b728083f9f42"
| where TimeCreated >= datetime(2021-08-10 11:11:18) and TimeCreated < datetime(2021-08-10 11:11:21)
| summarize Events = count() by EventID
```

Answer: 198 events in three seconds, 6 of them program starts. When you find one event that matters, look at what happened just before and after it.

### Lesson 8: follow a program to what it started

Each program start has a `ProcessGuid`. A program that it starts has the same value in `ParentProcessGuid`.

```kql
let Batch = CaseEvents
    | where FileId == "d7e5b728083f9f42" and EventID == 1
    | where tostring(EventData.Image) endswith @"\cmd.exe" and tostring(EventData.CommandLine) contains "1.bat"
    | project Guid = tostring(EventData.ProcessGuid);
CaseEvents
| where FileId == "d7e5b728083f9f42" and EventID == 1
| where tostring(EventData.ParentProcessGuid) in (Batch)
| order by TimeCreated asc
| project FileId, EventIndex, Time = format_datetime(TimeCreated, "yyyy-MM-dd HH:mm:ss.fff"), Computer, EventID, EventRecordID, Shows = strcat(EventData.ParentImage, " started: ", EventData.CommandLine)
```

`let` gives a result a name, so that the next query can use it. Answer: the batch file started 3 programs. In order they are events 11376, 11334 and 11322: `MsiExec.exe` twice, then `RunDll32.exe`.

Look at the numbers: the later event has the lower `EventIndex`. A recording is not always in order of time, so sort by `TimeCreated`. Events can also share the same time; then `EventRecordID` helps.

Not every log has these fields. Another log may link events by a different field, so read a few events and look for a value that comes back.

## 4. Save your evidence

First make the report and its folders. In a terminal, in the folder of this repository:

```
.venv\Scripts\python scripts\handson.py new H3
```

Save every query that an answer rests on, also one that shows that something is missing or normal. You do not have to save the ones you only tried.

**1. Give it the standard ending.** Replace `Shows` with the fields that matter for you:

```
| order by TimeCreated asc
| project FileId, EventIndex, Time = format_datetime(TimeCreated, "yyyy-MM-dd HH:mm:ss.fff"), Computer, EventID, EventRecordID, Shows = strcat(EventData.FieldOne, " ", EventData.FieldTwo)
```

`Time` is then always UTC, whatever the web tool is set to. A query that only counts, like lesson 2, can stay as it is, but you cannot cite an event from it.

**2. Save the query** as `queries/hands-on/H3/<name>.kql`. Use a short name without spaces that says what it shows. In Notepad, choose "All files" as the type, or the name will end in `.kql.txt`.

**3. Save the result.** Select the query, then **Export** > **Export to CSV**. Move the file to `evidence/hands-on/H3/<name>.csv`, with the same name as the query. Do not open it in Excel and save it, because Excel changes dates and long numbers.

**4. Read the whole file and look for secrets.** The script in step 7 knows only some forms of passwords, and the repository is public, so your eyes are the real check. Replace a password, a hash or a token with `<removed>`, in Notepad. Add a line to the query that says so: `// one password removed from the result`.

Keep only `.kql` files in the first folder and `.csv` files in the second. Notes and pictures belong outside the repository.

Keep each result at 100 rows or fewer. If it is longer, narrow the query or count.

A result with no rows cannot be exported as evidence. To show that something is missing, save a count of what is there instead, such as the events by kind.

## 5. Write the report

Write in `reports/H3.md`, in your own words. Replace every `TODO`, except in the line with the result at the top and under "Scored items": leave those two as they are until step 7. If something does not apply, write "None" and why.

- **Cite events** like this: `` `d7e5:11322` ``, the first four characters of the `FileId`, a colon and the `EventIndex`. Every cited event has to be in a saved result.
- **Timeline:** one row per step that matters, oldest first, each with an event, with the time as in your result, such as `2021-08-10 11:11:19`. Leave out events more than 30 days away from the middle of the recording and mention them under "Also seen, not scored".
- **More than one recording:** make one timeline table for each, with an empty line and a heading such as `### Recording 1` above it. In an answer you can use the same headings.
- **Answers:** begin with the answer, then the evidence. If the log does not show it, say that, and say what would show it. "The log does not show this" is a good answer when it is true.
- **Keep apart what you see and what you conclude.** "The event shows X" and "this suggests Y" are different sentences.
- **Impact:** what the attacker could now do or know, and what you cannot tell.
- **Response steps:** what you would do if this were real, most urgent first.
- **Lessons:** what would have stopped it or shown it earlier, and what you learned about the logs.
- **Addresses** are written as `192.0.2[.]1` and links as `hxxp://`, so that nobody can click them.
- **Summary:** write it last. Two to four sentences that someone without a technical job can follow.

If you are stuck, go back to lesson 2, take one kind of event at a time, look up what it means and read a few examples. Then ask what you would expect to see next, and look for that.

## 6. Write down any help

Using help is fine. Hiding it is not. Under "Help I had", start the line with `yes` or `no`, and add one row for each time you used an AI assistant. For example:

| When (UTC) | Tool | What I asked | What it gave me | What I did with it, and which answer or item it touched |
|---|---|---|---|---|
| 2026-01-31 14:05 | name of the assistant | Why does this query give an error? (query for question 2) | A bracket was missing | Fixed it myself; question 2, no effect on the evidence |

If a query in the table has a `|`, write it as `\|`. Write it down at the time, not at the end. List web pages, reports and people in the line "Other help".

| What you asked for | Allowed? | Effect on the score |
|---|---|---|
| How KQL works, or why a query gives an error | Yes, write it down | None |
| What an event ID, field or code means in general | Yes, write it down | None |
| Correcting spelling and grammar | Yes, write it down | None |
| What to look for in this case, a query for it, or what an event in it means | Better not. If you did, write it down | The item counts as "Found with help" |
| Writing an answer or the report | No: the report has to be yours | If it happened, write it down. The items it touched count as "Found with help" |

An assistant that can read this repository can see the scored items. Tell it not to open them, or ask your question somewhere else. Never give an assistant the address of your cluster.

## 7. Check, commit, score

**1. Check that nothing is missing:**

```
.venv\Scripts\python scripts\handson.py check H3
```

It lists what is missing: empty parts, events you cite but did not save, times that do not match, or something that looks like a password. It misses some forms of passwords, so it does not replace reading the files yourself. A line that starts with "note" is a question to you, not an error. The script does not know whether an answer is right, and it does not say so. When nothing is missing, it says that the report is ready to commit.

**2. Commit, before you see the scored items.** The history then shows that your evidence came first:

```
git add reports/H3.md queries/hands-on/H3 evidence/hands-on/H3
git commit -m "H3: report before scoring"
```

Do not push yet.

**3. Show the scored items:**

```
.venv\Scripts\python scripts\handson.py items H3
```

This works only when the report is complete and committed.

**4. Score yourself** in the table at the end of the report, one row per item. Write only its short name, the part before the colon, in the first column:

| Result | When |
|---|---|
| Found | A saved result has an event that shows it, and you cite that event, with its record number if it has one: `` `d7e5:11322` (record 51393) `` |
| Not found | Everything else, also "partly", "probably", and a step that was never recorded. Say why |
| Found with help | You have the evidence, but help pointed you to it. It is not counted |

If an item names an effect, such as "deleted" or "copied", an event has to show the effect. A command that asks for it is not enough. The other cases were scored in the same way.

Leave the answers as they were, also if the items show that you missed something. Put what you noticed later under "Lessons" and say that it came after scoring. Then fill in the line at the top, such as `**Result: found 2 of 3**`. Only "Found" counts.

**5. Run `check` again** until it says that the report is complete, and commit once more with the message `H3: scored`.

A low score with good evidence is a good report.

## 8. The cases

For each case: run lesson 1 with its `FileId` and compare the number of events, then lesson 2. Then work on the questions.

### H3: Remote command execution between two computers

One short Security log recording. The task is to rebuild the order of events.

| Recording | `FileId` | Events |
|---|---|---:|
| 1 | `47d5075d07a51d21` | 30 |

1. Which account was used, and from which address?
2. What was copied to the target, and through which share?
3. What was installed on the target, and what did it run?
4. In which order did this happen?
5. Could this be normal administration? What would you check to decide?

### H2: Kerberos logon failures on a domain controller

Three short Security log recordings that look alike at first. The task is to tell them apart. Keep them apart in your queries and in the report, and call them recording 1, 2 and 3.

| Recording | `FileId` | Events |
|---|---|---:|
| 1 | `bb6e23b0cef01ae2` | 52 |
| 2 | `f790ec5ea616b589` | 42 |
| 3 | `a69b1dacb13b2b97` | 54 |

1. Which accounts were tried in each recording, and from which address?
2. Which result codes appear, and what do they mean?
3. Which accounts exist and which do not, judging only from the logs?
4. Did any attempt succeed?
5. Which of the three would you escalate first, and why?

### H1: Credentials taken from a workstation

> **Warning. The plan links to a documentation page for this case, and that page holds the full answers. Do not open it before your report is written and committed. An item that you find after opening it does not count: score it as "Found with help".** The report has a line for the time you opened the page, or "not opened".

One workstation, from the first malicious program to stolen credentials.

| Recording | `FileId` | Events |
|---|---|---:|
| 1 | `2b32f11b1465f49d` | 42,482 |

1. Which user and which computer are affected?
2. What was the first malicious program, and how was it started?
3. What did the attacker look up about the computer and the user?
4. How were the credentials taken, and where was the result saved?
5. Which outside address was contacted?
6. What should be done first to contain this?

This recording is too large to read. Use lesson 4: count, leave out what is normal, and read what remains.

After the final commit you can open the page and compare. Fill in the time, and write what you missed under "Lessons". Do not change the score or the answers. Commit that as `H1: after reading the documentation`.
