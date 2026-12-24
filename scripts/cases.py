"""Run the case queries, save their output and build the case reports from it.

    .venv\\Scripts\\python scripts\\cases.py run [C1 ...]   run queries/cases/ on the cluster, save evidence/cases/
    .venv\\Scripts\\python scripts\\cases.py report         write reports/ from the saved evidence, offline
    .venv\\Scripts\\python scripts\\cases.py check          offline: citations, scores, redaction, reports up to date

An item in data/cases.yml is found when the query with its name returns at least one event. Nothing else sets a score.
Text for the reports is in data/findings/. In it, [6fb7:3301] cites an event (start of the FileId, EventIndex),
{t 6fb7:3301} is its time, {min a b} the minutes between two events and {q query.Column} a value from a query's first row.
`check` tests that text, scores, queries and saved output agree. Whether an event proves its item is a judgement that a reader has to make.
Only cases C1 to C5 are handled. The hands-on cases H1 to H3 have no queries here, and a query that names their files is refused.
"""
import copy, datetime as dt, hashlib, json, pathlib, re, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
import ingest, phase0, prereg, yaml

QUERIES, EVIDENCE, FINDINGS, REPORTS = ROOT / "queries" / "cases", ROOT / "evidence" / "cases", ROOT / "data" / "findings", ROOT / "reports"
CASES = {c["id"].split("-")[0]: c for c in prereg.load("cases.yml")["cases"] if c["kind"] == "assistant"}
FILES = {(source, f["path"]): fid for fid, f, source, _ in ingest.plan()[1]["CaseEvents"]}
MAX_ROWS, MAX_TEXT = 60, 600
REF = r"[0-9a-f]{4}:\d+"

SECRETS = [  # (pattern, replacement); the replacement must not match the pattern again. A new form in a new query needs a new line here.
    (r"(?i)(\b(?:7za?|rar|psexec(?:64)?)(?:\.exe)?\"?\s(?:.*?\s)?-p\s*)(?![<\s])(?:\"[^\"]*\"|\S+)", r"\1<password removed>"),
    (r"(?i)(\s-hp)(?!<)(?:\"[^\"]*\"|\S+)", r"\1<password removed>"),
    (r"(?i)((?:--set-password|\s-password:?|/password:|ConvertTo-SecureString(?:\s+-\w+)*)\s*)(?![<$\s-])(?:\"[^\"]*\"|\S+)", r"\1<password removed>"),
    (r"(?i)(name=\"(?:Secure)?Password\"; value=\")(?!<)[^\"]+", r"\1<password removed>"),
    (r"(?i)(\bnet1?(?:\.exe)?\s+user\s+\S+\s+)(?![</])\S+(?=.*/add)", r"\1<password removed>"),
    (r"(?i)(\becho\s+)(?!<)\S+(?=\s*\|.*--set-password)", r"\1<password removed>"),
    (r"\b[0-9a-fA-F]{32,}\b", "<hash removed>"),
    (r"[A-Za-z0-9+/=]{100,}", "<long encoded text removed>"),
]


def redact(text):
    for pattern, new in SECRETS:
        text = re.sub(pattern, new, text)
    return text


def defang(text):
    """Addresses and links in reports cannot be clicked. Documentation links are added after this step."""
    return re.sub(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})\b", r"\1[.]\2", re.sub(r"(?i)\bhttp(s?)://([\w-]+(?:\.[\w-]+)*)\.(\w+)", r"hxxp\1://\2[.]\3", text))


def file_ids(case):
    return {FILES[CASES[case]["source"], p] for p in CASES[case]["files"]}


def queries(case):
    return {p.stem: p.read_text(encoding="utf-8") for p in sorted((QUERIES / case).glob("*.kql"))}


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def scope(case, name, text):
    """Every read of the table is followed by a filter on this case's files, and no other file is named."""
    code = "\n".join(line for line in text.splitlines() if not line.strip().startswith("//"))
    bad, one = [], r'"[0-9a-f]{16}"'
    blank = lambda m: m[0] if re.fullmatch(one, m[0]) else '""'  # other strings are emptied, so that their content is not read as code
    bare = re.sub(r'@"(?:[^"]|"")*"|"(?:\\.|[^"\\])*"|@?\'[^\']*\'', blank, code)
    reads = re.findall(r"\bCaseEvents\s*\|\s*where\s+FileId\s+(?:==\s*" + one + r"|in\s*\(" + one + r"(?:,\s*" + one + r")*\))\s*(and\b[^|]*)?(?:\||\Z)", bare)
    # An "or" next to the filter would undo it, and wildcards, search, find, table() and the like can read a table without naming it.
    if (len(re.findall(r"\bCaseEvents\b", code)) != len(reads) or any(re.search(r"\bor\b", r) for r in reads)
            or "HeldOut" in code or re.search(r"\bunion\b[^|]*\*|\b(search|find|table|database|cluster|external_table|externaldata|materialized_view)\b", bare)):
        bad.append(f"{case}/{name}: reads a table without a FileId filter")
    if not set(re.findall(r"\b[0-9a-f]{16}\b", code)) <= file_ids(case):
        bad.append(f"{case}/{name}: names a file outside the case")
    return bad


# ---------------------------------------------------------------- cluster

def run(k, *which):
    ok = True
    for case in which or CASES:
        out = {"case": CASES[case]["id"], "ran": f"{dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M} UTC", "queries": {}}
        for name, text in queries(case).items():
            if bad := scope(case, name, text):
                sys.exit("\n".join(bad))
            try:
                rows = k.run(text)
            except Exception as e:
                ok = False
                print(case, name, "FAILED", phase0.clean(str(e)[:600], k.host), flush=True)
                continue
            if len(rows) > MAX_ROWS:
                ok = False
                print(case, name, "returned", len(rows), "rows; the evidence has to stay readable", flush=True)
                continue
            out["queries"][name] = {"sha256": sha(text), "rows": [{c: value(v, k.host) for c, v in r.items()} for r in rows]}
            print(case, name, len(rows), flush=True)
        EVIDENCE.mkdir(parents=True, exist_ok=True)
        (EVIDENCE / f"{case}.json").write_text(json.dumps(out, indent=1, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")
    return ok


def value(v, host):
    if isinstance(v, dt.datetime):
        return v.strftime("%Y-%m-%dT%H:%M:%S.") + f"{v.microsecond // 1000:03d}Z"
    if isinstance(v, (dict, list)):
        v = json.dumps(v)
    return redact(phase0.clean(v, host))[:MAX_TEXT] if isinstance(v, str) else v


# ---------------------------------------------------------------- report

def load(case):
    path = EVIDENCE / f"{case}.json"
    return (json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"ran": "", "queries": {}},
            yaml.safe_load((FINDINGS / f"{case}.yml").read_text(encoding="utf-8")))


def events_in(ev):
    return {f"{r['FileId'][:4]}:{r['EventIndex']}": r for q in ev["queries"].values() for r in q["rows"] if "EventIndex" in r}


def when(row):
    return dt.datetime.fromisoformat(row["TimeCreated"].replace("Z", "+00:00"))


def fill(text, ev, seen):
    """Replace the marks described at the top with values from the saved output."""
    def mark(m):
        kind, *args = m[1].split()
        if kind == "t":
            return f"{when(seen[args[0]]):%H:%M:%S}"
        if kind == "min":
            return f"{(when(seen[args[1]]) - when(seen[args[0]])).total_seconds() / 60:.0f}"
        query, column = args[0].split(".")
        v = ev["queries"][query]["rows"][0][column]
        return f"{v:,}" if isinstance(v, int) else str(v)
    return re.sub(rf"\[({REF})\]", r"(`\1`)", re.sub(r"\{((?:t|min|q) [^}]+)\}", mark, text)).replace(") (`", "; `").replace("`); `", "`, `")


def table(head, rows):
    cell = lambda x: str(x).replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head), *("| " + " | ".join(map(cell, r)) + " |" for r in rows), ""]


def cite(ref, seen):
    record = seen[ref].get("EventRecordID")
    return f"`{ref}`" + (f" (record {record})" if record is not None else "")


def result(ev, item):
    return bool(ev["queries"][item]["rows"])


def build(case, ev, f):
    c, seen = CASES[case], events_in(ev)
    say = lambda t: fill(t.strip(), ev, seen)
    names = {fid[:4]: (fid, p.rsplit("/", 1)[-1]) for p in c["files"] for fid in [FILES[c["source"], p]]}
    found = sum(result(ev, i["id"]) for i in c["found"])
    body = [f"# {case}: {c['title']}", "",
            "**Known-answer exercise on a public lab recording, not a real incident.** Prepared with an AI assistant, which wrote the queries and this report.", "",
            f"**Result: found {found} of {len(c['found'])}** registered items. The questions and items were fixed in [PREREG.md](../PREREG.md) before any query was run. The queries were written after the files had been read offline, as the changelog there says.", "",
            "All times are UTC, from `TimeCreated`. `6fb7:3301`-style references are the start of the file's `FileId` and the event's `EventIndex`. "
            "Passwords, hashes and long encoded text are removed, and addresses are written so they cannot be clicked.".replace("6fb7:3301", next(iter(seen), "abcd:1")), "",
            "## Summary", "", say(f["summary"]), "", "## What happened", "", say(f["what"]).replace("\n", "\n\n"), "", "## Timeline", ""]
    days = sorted({seen[t["at"]]["TimeCreated"][:10] for t in f["timeline"]})
    for day in days:
        steps = sorted((t for t in f["timeline"] if seen[t["at"]]["TimeCreated"][:10] == day), key=lambda t: when(seen[t["at"]]))
        body += [f"### {day}", ""] + table(["Time (UTC)", "Computer", "What the event shows", "Event"],
                                         [[f"{when(seen[t['at']]):%H:%M:%S}", (seen[t["at"]]["Computer"] or "not given").split(".")[0], say(t["say"]), cite(t["at"], seen)] for t in steps])
    body += ["## Scored items", ""]
    body += table(["Item", "What the evidence must show", "ATT&CK", "Result", "Evidence, or why not"],
                  [[i["id"], i["what"], i["technique"], "**Found**" if result(ev, i["id"]) else "**Not found**",
                    say(f["items"][i["id"]]["say"]) + "".join(" " + cite(r, seen) + "." for r in f["items"][i["id"]].get("cite", []))] for i in c["found"]])
    body += ["## Evidence", "", f"Queries are in [`queries/cases/{case}`](../queries/cases/{case}), their saved output in [`evidence/cases/{case}.json`](../evidence/cases/{case}.json). They ran on {ev['ran']}. The key events, as the queries returned them:", ""]
    own = {}  # the text of an event comes from the query of the item that cites it
    for i in c["found"]:
        rows = events_in({"queries": {"": ev["queries"][i["id"]]}})
        for r in f["items"][i["id"]].get("cite", []):
            own.setdefault(r, rows[r])
    body += table(["Event", "Shows"], [[f"`{r}`", "`" + " ".join(x["Shows"][:420].split()).replace("`", "'") + ("..." if len(x["Shows"]) > 420 else "") + "`"] for r, x in own.items()])
    body += ["## Answers to the registered questions", ""]
    for n, (q, a) in enumerate(zip(c["questions"], f["answers"]), 1):
        body += [f"{n}. **{q}** {say(a)}"]
    body += ["", "## Impact", "", say(f["impact"]), "", "## Response steps", "", "What a responder would do if this were a live case:", ""]
    body += [f"{n}. {say(x)}" for n, x in enumerate(f["response"], 1)] + ["", "## Lessons", ""] + [f"- {say(x)}" for x in f["lessons"]]
    body += ["", "## Also seen, not scored", ""] + [f"- {say(x)}" for x in f["also"]]
    rows = ev["queries"]["files"]["rows"]
    body += ["", "## Data", ""] + table(["FileId", "File", "Events", "First", "Last", "Odd dates", "BITS client events"],
        [[f"`{r['FileId']}`", names[r["FileId"][:4]][1], f"{r['Events']:,}", r["First"][:19], r["Last"][:19], r["OddDates"], r["BitsEvents"]] for r in rows])
    body += ["Odd dates are events more than 30 days from the middle of their file. By the registered rule they would be left out of the timeline and evidence.", ""]
    body = [defang(x) for x in body]
    d = c["documentation"]
    links = d.items() if isinstance(d, dict) else [(None, x) for x in d]
    body += ["## Documentation used", "", *(f"- {n + ': ' if n else ''}{u}" for n, u in links), "", f"Known limits from the plan: {c['limits']}", "",
             "This page is generated by `scripts/cases.py report`."]
    return "\n".join(body) + "\n"


def report_path(case):
    return REPORTS / f"{CASES[case]['id']}.md"


def scores(cases):
    rows = []
    for case in cases:
        ev, _ = load(case)
        ids = [i["id"] for i in CASES[case]["found"]]
        rows.append([f"[{case}]({CASES[case]['id']}.md)", CASES[case]["title"], f"{sum(result(ev, i) for i in ids)} of {len(ids)}", ", ".join(i for i in ids if not result(ev, i)) or "none"])
    return "\n".join(["# Case reports", "", "Known-answer exercises on public lab recordings, prepared with an AI assistant. No total is given across cases, because the lists differ in length and quality.", "",
                      *table(["Case", "Title", "Found", "Not found"], rows), "Generated by `scripts/cases.py report`.", ""])


def report():
    REPORTS.mkdir(exist_ok=True)
    for case in CASES:
        report_path(case).write_text(build(case, *load(case)), encoding="utf-8", newline="\n")
    (REPORTS / "README.md").write_text(scores(CASES), encoding="utf-8", newline="\n")


# ---------------------------------------------------------------- check

def strings(x):
    if isinstance(x, str):
        yield x
    elif isinstance(x, (dict, list)):
        for y in (x.values() if isinstance(x, dict) else x):
            yield from strings(y)


def problems(case, ev, f, texts):
    bad = [p for n, t in texts.items() for p in scope(case, n, t)]
    if {n: sha(t) for n, t in texts.items()} != {n: q["sha256"] for n, q in ev["queries"].items()}:
        return bad + [f"{case}: the saved output does not belong to the current queries"]
    seen, items = events_in(ev), [i["id"] for i in CASES[case]["found"]]
    if list(f["items"]) != items or len(f["answers"]) != len(CASES[case]["questions"]):
        return bad + [f"{case}: items or answers do not match the registered lists"]
    for i in items:
        own = {f"{r['FileId'][:4]}:{r['EventIndex']}" for r in ev["queries"][i]["rows"]}
        cited = set(f["items"][i].get("cite", []))
        if not cited <= own or bool(cited) != bool(own):
            bad.append(f"{case} {i}: cited events are not the ones its query returned")
        if f["items"][i]["found"] != bool(own):
            bad.append(f"{case} {i}: the text says found={f['items'][i]['found']}, the query says {bool(own)}")
    prose = list(strings(f))
    refs = {r for t in prose for r in re.findall(REF, t)}
    bad += [f"{case}: {r} is not in the saved evidence" for r in sorted(refs - set(seen))]
    if any(r["FileId"] not in file_ids(case) for r in seen.values()):
        bad.append(f"{case}: evidence from another case")
    for t in prose:
        plain = re.sub(r"\{[^}]+\}|" + REF, "", t)
        if m := re.search(r"\b\d\d?:\d\d\b|\b\d[\d,]* (events|files|minutes|seconds|rows|times|notes|connections|folders|changes)\b", plain):
            bad.append(f"{case}: a typed number, use a mark instead: {m[0]}")
    for r in ev["queries"]["files"]["rows"]:
        if r["OddDates"]:
            bad.append(f"{case}: {r['FileId']} has odd dates, which the report has to leave out")
    for t in [*strings([q["rows"] for q in ev["queries"].values()]), *prose]:
        if redact(t) != t:
            bad.append(f"{case}: something that looks like a secret")
    return bad


def check():
    bad, sample = [], None
    for case in CASES:
        args = (case, *load(case), queries(case))
        now = problems(*args)
        bad += now
        if not now:
            sample = sample or args
            text = build(*args[:3])
            if not report_path(case).exists() or report_path(case).read_text(encoding="utf-8") != text:
                bad.append(f"{case}: the report is out of date")
            plain = re.sub(r"https://github\.com/\S+", "", text)  # documentation links hold commit hashes
            if redact(plain) != plain:
                bad.append(f"{case}: something that looks like a secret in the report")
    if not bad and (REPORTS / "README.md").read_text(encoding="utf-8") != scores(CASES):
        bad.append("reports/README.md is out of date")
    # The check has to be able to fail.
    if sample:
        first = CASES[sample[0]]["found"][0]["id"]
        hit = next(i for i in sample[2]["items"] if sample[2]["items"][i]["found"])
        for n, change in enumerate([
                lambda e, f, q: f["items"][hit].update(cite=["ffff:1"]), lambda e, f, q: f["items"][hit].update(found=False),
                lambda e, f, q: e["queries"][hit].update(rows=[]), lambda e, f, q: f["items"].pop(first),
                lambda e, f, q: f.update(summary="It took 12 minutes."), lambda e, f, q: f.update(summary="At [ffff:9]."),
                lambda e, f, q: f.update(summary="7z a x.7z -pletmein"), lambda e, f, q: q.update({hit: q[hit] + " "}),
                lambda e, f, q: q.update(extra="CaseEvents | count"),
                lambda e, f, q: q.update(extra='CaseEvents | where FileId == "0000000000000000"')]):  # the forms of scope() are tested below
            broken = copy.deepcopy(sample)
            change(*broken[1:])
            if not problems(*broken):
                bad.append(f"the check missed broken example {n}")
    own = sorted(file_ids("C1"))[0]
    assert not scope("C1", "x", f'CaseEvents\n| where FileId == "{own}" and EventID == 1\n| where EventID == 1 or EventID == 3')
    for text in ["union * | count", 'search "x"', "union Case* | count", 'table(strcat("Case", "Events")) | count', "CaseEvents | where FileId == FileId",
                 "['CaseEvents'] | count", '["HeldOut"] | count', "union kind=outer\n  Case* | count", f'CaseEvents | where FileId == "{own}" | union (["CaseEvents"] | where EventID == 1)',
                 f'CaseEvents | where FileId == "{own}" or true', f'CaseEvents | where FileId == "{own}" and EventID == 1 or true', "CaseEvents | where FileId == '0000000000000000'"]:
        if not scope("C1", "x", text):
            bad.append(f"scope() let through: {text}")
    assert defang("http://10.0.2.13:8080/x 10.0.2.13") == "hxxp://10.0.2[.]13:8080/x 10.0.2[.]13" and defang("https://a.example.com/b") == "hxxps://a.example[.]com/b"
    assert "letmein" not in (redact('"7z.exe" a -tzip x -pletmein') + redact("PsExec64.exe -u a -p letmein") + redact("Rar.exe a -hpletmein") + redact("AnyDesk.exe --set-password letmein") + redact("x -Password letmein") + redact('ConvertTo-SecureString "letmein" -AsPlainText') + redact('name="Password"; value="letmein"') + redact("net user bob letmein /add")
                                   + redact("rar.exe a -pletmein x.rar") + redact('PsExec64.exe -p"letmein now" cmd') + redact("x /password:letmein") + redact('ConvertTo-SecureString -AsPlainText "letmein"') + redact("echo letmein | AnyDesk.exe --set-password"))
    print("\n".join(bad) or f"ok: {len(CASES)} cases, every cited event is in the saved evidence and every score matches its query")
    return not bad


if __name__ == "__main__":
    command, rest = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    if command == "run" and set(rest) <= set(CASES):
        import traceback
        try:
            ok = run(ingest.Cluster(), *rest)
        except Exception:  # error texts can name the cluster or the account
            sys.exit(phase0.clean(traceback.format_exc(), phase0.setting("KUSTO_CLUSTER").rstrip("/").removeprefix("https://")))
        sys.exit(not ok)
    elif command == "report":
        report()
    elif command == "check":
        sys.exit(not check())
    else:
        sys.exit(__doc__)
