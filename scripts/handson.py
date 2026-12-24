"""The hands-on cases H1 to H3: start a report, check that it is complete, show the scored items. All offline.

    .venv\\Scripts\\python scripts\\handson.py new H3      make reports/H3.md and the folders for queries and results
    .venv\\Scripts\\python scripts\\handson.py check H3    what is still missing; says nothing about whether an answer is right
    .venv\\Scripts\\python scripts\\handson.py items H3    the scored items, only after the report is complete and committed
    .venv\\Scripts\\python scripts\\handson.py test        test this script on a made-up report

See docs/runbook.md. This script never reads the recordings and holds no answers.
"""
import csv, io, pathlib, re, subprocess, sys

import cases, prereg

ROOT = cases.ROOT
RUNBOOK, TEMPLATE = ROOT / "docs" / "runbook.md", ROOT / "docs" / "report-template.md"
HANDS_ON = {c["id"].split("-")[0]: c for c in prereg.load("cases.yml")["cases"] if c["kind"] == "hands-on"}
RESULTS = "Found", "Not found", "Found with help"
MAX_ROWS = 100
CITE = r"`([0-9a-f]{4}:\d+)`"
MOMENT = r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d"
SECRETS = [  # more forms than cases.redact() knows; still not every form
    r"(?i)\bnet1?(?:\.exe)?\"?\s+use\b[^\r\n]*?/user:[^\s`\"]+\s+(?![</*])\S+", r"(?i)\bnet1?(?:\.exe)?\"?\s+use\s+(?:\S:\s+)?\\\\\S+\s+(?![</*])\S+",
    r"(?i)\bnet1?(?:\.exe)?\"?\s+user\s+[^\s`\"/]+\s+(?![</*])\S+", r"(?i)/p(?:ass(?:word)?)?:(?!<|\w+=)[^\s*]"]
IN_LOGS = r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*(?![<*])\S"  # an ordinary sentence in a report can look like this


def paths(case):
    return ROOT / "reports" / f"{case}.md", ROOT / "queries" / "hands-on" / case, ROOT / "evidence" / "hands-on" / case


def file_ids(case):
    return [cases.FILES[HANDS_ON[case]["source"], p] for p in HANDS_ON[case]["files"]]


def blank(case):
    c = HANDS_ON[case]
    text = TEMPLATE.read_text(encoding="utf-8")
    for mark, value in {"id": case, "title": c["title"], "example": file_ids(case)[0][:4],
                        "questions": "\n\n".join(f"### {n}. {q}\n\nTODO" for n, q in enumerate(c["questions"], 1)),
                        "page": "- Documentation page of this case opened (date and time in UTC, or \"not opened\"): TODO\n" if case == "H1" else ""}.items():
        text = text.replace("{" + mark + "}", value)
    return text


def rows(section):
    """The cells of all tables, without the two header lines of each."""
    out, line_in_table = [], 0
    for x in map(str.strip, section.splitlines()):
        line_in_table = line_in_table + 1 if x.startswith("|") else 0
        if line_in_table > 2:
            out.append([c.strip() for c in re.split(r"(?<!\\)\|", re.sub(r"(?<!\\)\|$", "", x[1:]))])
    return out


def touched(text):
    """The table of scored items is no longer the empty one."""
    return rows(text.split("## Scored items")[-1]) != [["TODO"] * 3]


def before_secret(text, patterns):
    """The words before the first thing that looks like a secret, never the thing itself. None if there is nothing."""
    clean = cases.redact(text)
    at = [m.start() for p in patterns if (m := re.search(p, text))]
    if clean != text:
        at.append(next((i for i, (a, b) in enumerate(zip(text, clean)) if a != b), len(clean)))
    return " ".join(text[max(0, min(at) - 40):min(at)].split()) if at else None


def read(p):
    """The text of a query or report, or the rows of a result."""
    csv.field_size_limit(10_000_000)
    try:
        text = p.read_text(encoding="utf-8-sig")
        if p.suffix.lower() != ".csv":
            return text
        table = list(csv.DictReader(io.StringIO(text, newline="")))
    except (UnicodeDecodeError, csv.Error):
        sys.exit(f"{p.name} cannot be read. Save it again with the encoding UTF-8, or export it again.")
    if any(None in r or None in r.values() for r in table):
        sys.exit(f"{p.name} is damaged: a row has more or fewer cells than the header. Export it again.")
    return table


def private():
    """Parts of the cluster address that must not be in a file. The address itself is only in .env."""
    env = ROOT / ".env"
    host = re.search(r"(?m)^\s*KUSTO_CLUSTER\s*=\s*[\"']?(?:https://)?([^./\s\"']+)", read(env)) if env.exists() else None
    return ["kusto.windows.net", "dataexplorer.azure.com/clusters", *([host[1].lower()] if host else [])]


def problems(case, text, queries, results, secret, scoring=True):
    """Everything that is still missing, in words. scoring=False leaves out the score, which comes last."""
    bad, seen, ids = [], {}, file_ids(case)
    if not results:
        bad.append("no saved results yet")
    bad += [f"{n}: the query is saved, its result is not" for n in sorted(set(queries) - set(results))]
    bad += [f"{n}: the result is saved, its query is not" for n in sorted(set(results) - set(queries))]
    bad += [f"{n}: the query file is empty" for n, q in queries.items() if not q.strip()]
    for n, table in results.items():
        if not table:
            bad.append(f"{n}: the result has no rows")
        if len(table) > MAX_ROWS:
            bad.append(f"{n}: {len(table)} rows; narrow the query or summarise, so that a reader can check it")
        for r in table:
            if "FileId" in r and r["FileId"] not in ids:
                bad.append(f"{n}: a row from a file that is not in this case")
                break
            if {"FileId", "EventIndex"} <= set(r):
                if not {"Time", "EventRecordID"} <= set(r):
                    bad.append(f"{n}: the columns Time and EventRecordID are needed, see the standard ending in the runbook")
                    break
                seen[f"{r['FileId'][:4]}:{r['EventIndex']}"] = r

    parts = re.split(r"(?m)^## +(.+?)\s*$", text)
    sections = dict(zip(parts[1::2], parts[2::2]))
    wanted = re.findall(r"(?m)^## (.+)$", TEMPLATE.read_text(encoding="utf-8"))
    bad += [f"section missing: {s}" for s in wanted if s not in sections]
    for name, body in sections.items():
        if name != "Scored items" and re.search(r"\bTODO\b", body):
            bad.append(f"{name}: still has a TODO")
        if name in wanted and not body.strip():
            bad.append(f"{name}: is empty")
    for n, q in enumerate(HANDS_ON[case]["questions"], 1):
        m = re.search(rf"(?ms)^### {n}\. {re.escape(q)}\s*$(.*?)(?=^### \d+\. |\Z)", sections.get("Answers", ""))
        if not m or not m[1].strip():
            bad.append(f"question {n}: the question was changed or has no answer")
    bad += [f"write {m[0]} with four characters before the colon and between two ` signs" for m in re.finditer("|".join(rf"(?<!`)\b{i[:4]}:\d+|\b{i}:\d+" for i in ids), text)]
    bad += [f"{ref} is cited, but is not in a saved result" for ref in sorted(set(re.findall(CITE, text)) - set(seen))]
    timeline = rows(sections.get("Timeline", ""))
    if not timeline:
        bad.append("Timeline: no rows")
    for block in re.split(r"\n\s*\n", sections.get("Timeline", "")):  # one table per recording is fine, each in order
        times = [m[0] for r in rows(block) if (m := re.match(MOMENT, r[0]))]
        if times != sorted(times):
            bad.append("Timeline: the oldest event has to come first")
    for r in timeline:
        refs = re.findall(CITE, r[-1])
        if not refs:
            bad.append(f"Timeline: the row at {r[0]} cites no event")
        if not re.match(MOMENT, r[0]) or (known := [seen[x]["Time"] for x in refs if x in seen]) and not any(t.startswith(r[0]) for t in known):
            bad.append(f"Timeline: the time {r[0]} is not the time of an event it cites, written like 2021-08-10 11:11:19")

    used = re.search(r"(?m)^- AI assistant used: *(yes|no)\b(.*)$", sections.get("Help I had", ""), re.I)
    log = rows(sections.get("Help I had", ""))
    if not used:
        bad.append('Help I had: "AI assistant used" has to start with yes or no')
    elif (used[1].lower() == "yes") != bool(log):
        bad.append("Help I had: with yes, fill in one row per use; with no, the table stays empty")
    if any(len(r) != 5 or not all(r) for r in log):
        bad.append("Help I had: a row needs five cells with text; a | inside a cell is written as \\|")
    if case == "H1" and not re.search(r"(?m)^- Documentation page of this case opened .*: *(not opened|\d{4}-\d\d-\d\d \d\d:\d\d)", text):
        bad.append('What I had seen before: the line about the documentation page needs "not opened" or a date and time, like 2026-01-31 14:05')

    if scoring:
        table, items = rows(sections.get("Scored items", "")), [i["id"] for i in HANDS_ON[case]["found"]]
        if [r[0] for r in table] != items:
            bad.append(f"Scored items: one row for each of {', '.join(items)} is needed, in this order, with only that name in the first column")
        for r in table:
            if len(r) != 3 or r[1] not in RESULTS or not r[2] or "TODO" in r[2]:
                bad.append(f"Scored items: {r[0]} needs one of {', '.join(RESULTS)}, and a text")
                continue
            refs = re.findall(CITE, r[2])
            if r[1] != "Not found" and not refs:
                bad.append(f"Scored items: {r[0]} is {r[1].lower()} but cites no event")
            for x in refs:
                record = seen.get(x, {}).get("EventRecordID")
                if record and not re.search(rf"\brecord {re.escape(record)}\b", r[2]):
                    bad.append(f"Scored items: {r[0]} cites {x} without its record number, written as (record 123)")
        line = f"**Result: found {sum(len(r) > 1 and r[1] == 'Found' for r in table)} of {len(items)}**"
        if line not in text:
            bad.append(f"the line with the result should be: {line}")

    everything = {"the report": [text], **{f"query {n}": [q] for n, q in queries.items()},
                  **{f"result {n}": [str(v) for r in t for v in r.values()] for n, t in results.items()}}
    for where, texts in everything.items():
        for t in texts:
            if (words := before_secret(t, SECRETS if where == "the report" else [*SECRETS, IN_LOGS])) is not None:
                bad.append(f'{where}: something that looks like a password, a hash or a long encoded text, after "...{words}". Replace it with <removed>. If it is harmless, reword the sentence or show other fields.')
                break
        if any(s in t.lower() for t in texts for s in secret):
            bad.append(f"{where}: something that looks like the cluster address")
    if cases.defang(text) != text:
        bad.append("the report: write addresses as 192.0.2[.]1 and links as hxxp://, so that nobody can click them")
    return bad


def load(case):
    report, q, e = paths(case)
    if not report.exists():
        sys.exit(f"no report yet; run: handson.py new {case}")
    for folder, kind in ((q, ".kql"), (e, ".csv")):
        if other := [p.name for p in folder.rglob("*") if p.is_dir() or p.suffix.lower() != kind]:
            sys.exit(f"{folder.relative_to(ROOT)} may only hold {kind} files, because nothing else is checked. Move away: {', '.join(other)}")
    return read(report), *({p.stem: read(p) for p in sorted(folder.iterdir())} if folder.exists() else {} for folder in (q, e))


def notes(case, text):
    """Things that can be right, but are worth a second look."""
    for n, part in enumerate(re.split(r"(?m)^### \d+\. ", text.split("## Impact")[0])[1:], 1):
        if not re.search(CITE, part):
            print(f"note: the answer to question {n} cites no event. If the log does not show it, say so in the answer.")
    if m := re.search(r"(?m)^- Documentation page of this case opened .*: *(\d{4}-\S+ \S+)", text):
        print(f"note: the documentation page was opened at {m[1]}. An item found after that is \"Found with help\".")
    if len(private()) < 3:
        print("note: no cluster address found in .env, so the check for it only knows the general form")


def new(case):
    report, q, e = paths(case)
    if report.exists():
        sys.exit(f"{report.relative_to(ROOT)} is already there and was not changed")
    for folder in (q, e):
        folder.mkdir(parents=True, exist_ok=True)
    report.write_text(blank(case), encoding="utf-8", newline="\n")
    print(*(p.relative_to(ROOT) for p in (report, q, e)), sep="\n")


def check(case):
    parts = load(case)
    notes(case, parts[0])
    committed = not subprocess.run(["git", "cat-file", "-e", f"HEAD:reports/{case}.md"], cwd=ROOT, capture_output=True).returncode
    if not (committed and touched(parts[0])):  # not scored yet; the names of the items are not shown before the first commit
        bad = problems(case, *parts, private(), scoring=False)
        if touched(parts[0]):
            bad.append("Scored items: leave this table as it was in the empty report until the report is committed: | TODO | TODO | TODO |")
        print("\n".join(bad) or f"{case} is ready to commit. After that, show the scored items with: handson.py items {case}")
        return not bad
    bad = problems(case, *parts, private())
    print("\n".join(bad) or f"{case} is complete. This does not mean that the answers are right: only a reader can judge that.")
    return not bad


def items(case):
    bad = problems(case, *load(case), private(), scoring=False)
    if bad:
        sys.exit("finish the report first:\n" + "\n".join(bad))
    report, *folders = paths(case)
    files = [report, *(p for folder in folders for p in folder.iterdir())]
    git = lambda *a: subprocess.run(["git", *a, "--", *map(str, files)], cwd=ROOT, capture_output=True, text=True)
    known, changed = git("ls-files", "--error-unmatch"), git("status", "--porcelain", "--untracked-files=all")
    if known.returncode or changed.returncode or changed.stdout.strip():  # the first also catches files that git ignores
        sys.exit("commit the report, queries and results first, so that the history shows they were written before the items were opened")
    for i in HANDS_ON[case]["found"]:
        print(f"{i['id']}: {i['what']} ({i['technique']})")


def test():
    """A made-up report has to pass, and each way of breaking it has to be noticed."""
    fid = file_ids("H1")[0]
    ref, n = f"{fid[:4]}:0", len(HANDS_ON["H1"]["found"])
    results = {"made-up": [{"FileId": fid, "EventIndex": "0", "Time": "2000-01-01 00:00:01.000", "EventRecordID": "7", "Shows": "made up"}]}
    text = blank("H1").replace("| TODO | TODO | TODO | TODO |", f"| 2000-01-01 00:00:01 | X | made up | `{ref}` |")
    text = text.replace("| TODO | TODO | TODO |", "\n".join(f"| {i['id']} | Found | `{ref}` (record 7) |" for i in HANDS_ON["H1"]["found"]))
    text = text.replace("**Result: TODO**", f"**Result: found {n} of {n}**").replace("AI assistant used: TODO", "AI assistant used: no").replace('"not opened"): TODO', '"not opened"): not opened').replace("TODO", "made up")
    queries, secret = {"made-up": "made up"}, ["secret-host"]
    assert problems("H1", text, queries, results, secret) == [], problems("H1", text, queries, results, secret)
    row = results["made-up"][0]
    first = f"| 2000-01-01 00:00:01 | X | made up | `{ref}` |\n"
    assert first in text
    used = text.replace("used: no", "used: yes")
    for name, args in {
            "blank report": (blank("H1"), queries, results), "no results": (text, {}, {}), "no query": (text, {}, results), "no result": (text, {**queries, "b": "x"}, results),
            "unknown event": (text + f"`{fid[:4]}:9`", queries, results), "other file": (text, queries, {"made-up": [{**row, "FileId": "0" * 16}]}),
            "too many rows": (text, queries, {"made-up": [row] * (MAX_ROWS + 1)}), "wrong time": (text.replace("00:00:01 |", "00:00:02 |"), queries, results),
            "section gone": (text.replace("## Impact", "## Else"), queries, results), "question changed": (text.replace("### 1. ", "### 1. Not "), queries, results),
            "help without a log": (used, queries, results), "page line empty": (text.replace("not opened\n", "\n"), queries, results),
            "wrong count": (text.replace(f"found {n} of", f"found {n - 1} of"), queries, results), "help counted": (text.replace("| Found |", "| Found with help |", 1), queries, results),
            "no record number": (text.replace("(record 7)", "", 1), queries, results), "password": (text + "net user bob letmein /add", queries, results),
            "cluster address": (text, {"made-up": "// Secret-Host"}, results), "live address": (text + "192.0.2.1", queries, results),
            "reference without marks": (text + f" {ref} ", queries, results), "full FileId": (text + f"`{fid}:0`", queries, results),
            "wrong order": (text.replace(first, first + first.replace("00:01", "00:00")), queries, {"made-up": [row, {**row, "EventIndex": "1", "Time": "2000-01-01 00:00:00"}]}),
            **{f"password form {p}": (text, queries, {"made-up": [{**row, "Shows": p}]}) for p in (
                r"net use \\x\y /user:bob letmein", r"net use Z: \\x\y letmein /user:bob", "net user bob letmein", "cmdkey /add:x /user:bob /pass:letmein", "x /p:letmein", "password: letmein")}}.items():
        assert problems("H1", *args, secret), f"not noticed: {name}"
    log = "|---|---|---|---|---|\n"
    assert not problems("H1", used.replace(log, log + "| a | b | c | d | e |\n"), queries, results, secret)
    head = "| Time (UTC) | Computer | What the event shows | Event |\n|---|---|---|---|\n"
    assert not problems("H1", text.replace(first, first + "\n### Recording 2\n\n" + head + first), queries, results, secret)
    assert not problems("H1", text.replace("### 2. ", "### Recording 2\n\nmade up\n\n### 2. "), queries, results, secret)
    assert not problems("H1", text.replace("made up |", r"made \| up |"), queries, {"made-up": [{**row, "Shows": r"net use \\x\y /user:bob <removed>"}]}, secret)
    assert touched(text) and not touched(blank("H1")) and not touched(blank("H1").replace("| TODO | TODO | TODO |", "| TODO  |  TODO | TODO   |"))
    for harmless in ("a wrong password: this is", "runas /user:bob cmd.exe", "msbuild /p:Configuration=Release", "`net use` was run"):
        assert before_secret(harmless, SECRETS) is None, harmless
    assert before_secret("then net user bob letmein", SECRETS) == "then"
    assert not problems("H1", re.sub(r"\*\*Result.*", "**Result: TODO**", text), queries, results, secret, scoring=False)
    # The runbook asks the registered questions, names every recording, and gives nothing away.
    book = RUNBOOK.read_text(encoding="utf-8")
    for case, c in HANDS_ON.items():
        assert all(f"{k}. {q}" in book for k, q in enumerate(c["questions"], 1)) and all(f in book for f in file_ids(case)), case
        for shown in (book, blank(case)):
            for secret_text in [*c["documentation"].values(), *(i["what"] for i in c["found"]), *(pathlib.PurePosixPath(p).stem for p in c["files"])]:
                assert secret_text not in shown, f"{case}: a hint is shown: {secret_text}"
    for block in re.findall(r"```kql\n(.*?)```", book, re.S):
        assert not set(re.findall(r"\b[0-9a-f]{16}\b", block)) & {f for case in HANDS_ON for f in file_ids(case)}, "a query on a hands-on recording"
    print("ok: a complete made-up report passes, every broken one is noticed, and the runbook holds no scored item, file name or documentation link")


if __name__ == "__main__":
    command, case = (sys.argv[1:] + ["", ""])[:2]
    if command == "test":
        test()
    elif command in ("new", "check", "items") and case.upper() in HANDS_ON:
        sys.exit({"new": new, "check": check, "items": items}[command](case.upper()) is False)
    else:
        sys.exit(__doc__)
