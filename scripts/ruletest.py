"""Run the 50 frozen rules on the held-out data and score them as registered in PREREG.md, section 3.

    .venv\\Scripts\\python scripts\\ruletest.py test      made-up results through the scoring, offline
    .venv\\Scripts\\python scripts\\ruletest.py run       check the table and the frozen files, run every rule once, save evidence/rules/
    .venv\\Scripts\\python scripts\\ruletest.py report    write docs/rule-results.md and docs/rule-results-files.md from the first complete run
    .venv\\Scripts\\python scripts\\ruletest.py check     offline: scoring test, first run, miss reasons, reports up to date

The first complete run is the result. After it, run is refused unless a registered label is given: "after tuning" or "after harness fix".
A run is complete when every rule gave a result or failed on all attempts. It stops as partial when STOP rules in a row fail,
because then the service is down and not the query. Partial runs are kept too, and no run file is ever changed afterwards.
Reasons for misses are in data/miss-reasons.yml, written after the run. Misses without a usable event type get their reason from the list of files.
"""
import collections, datetime as dt, hashlib, json, pathlib, re, subprocess, sys, time

import prereg, yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
RUNS, REASONS = ROOT / "evidence" / "rules", ROOT / "data" / "miss-reasons.yml"
REPORT, PER_FILE = ROOT / "docs" / "rule-results.md", ROOT / "docs" / "rule-results-files.md"
LABELS = "registered", "after tuning", "after harness fix"
ATTEMPTS, PAUSE, STOP = 3, 30, 3
NO_TYPE, ERROR = "event type not in the file", "query error"
LIST = [NO_TYPE, "no rule for that variant", "rule logic did not match", "field mapping", "parsing problem", ERROR]  # PREREG.md, section 3.5
GROUPS = ["Fired", "Fired only on other techniques", "No hits", "Not tested", "Error"]
LAB = {"files": 160, "detected": 57, "average": "36.2%", "url": f"https://github.com/{prereg.LAB_REPO}/blob/{prereg.LAB_COMMIT}/RESULTS.md"}
FAULT = "f1a101015345aa2d"  # the known reader fault, see PREREG.md, section 6
parent = prereg.parent


# ---------------------------------------------------------------- scoring

def own(x, key):
    return {parent(t) for t in x[key]}


def readable(rule, f):
    """The file holds at least one event type that the rule reads."""
    return any(e in f["logs"].get(c, {}) for c, ids in rule["events"].items() for e in ids)


def score(files, rules, hits, errors):
    """hits: rule name -> {file id: events}. errors: names of rules without a result. Everything in the report comes from here."""
    pairs = []
    for f in files:
        for t in sorted(own(f, "labels")):
            mine = [r for r in rules if t in own(r, "techniques")]
            pairs.append({"file": f["file_id"], "technique": t, "format": f["format"], "usable": any(readable(r, f) for r in mine),
                          "fired": [r["name"] for r in mine if f["file_id"] in hits.get(r["name"], {})],
                          "error": any(r["name"] in errors and readable(r, f) for r in mine)})
    labels = {f["file_id"]: own(f, "labels") for f in files}
    cross = [(r["name"], i) for r in rules for i in hits.get(r["name"], {}) if not own(r, "techniques") & labels[i]]
    rows = []
    for r in rules:
        got, has = set(hits.get(r["name"], {})), [f for f in files if readable(r, f)]
        mine = {i for i in got if own(r, "techniques") & labels[i]}
        group = 4 if r["name"] in errors else 3 if not has else 0 if mine else 1 if got else 2
        rows.append({"rule": r["name"], "group": GROUPS[group], "own": len(mine), "other": len(got - mine), "readable": len(has),
                     "readable_own": sum(bool(own(r, "techniques") & labels[f["file_id"]]) for f in has)})
    return {"pairs": pairs, "cross": cross, "rules": rows}


def rates(pairs):
    """(detected, all pairs, pairs with a usable event type). A detected pair always has one."""
    return sum(bool(p["fired"]) for p in pairs), len(pairs), sum(p["usable"] for p in pairs)


def average(pairs, which):
    """Plain average over the techniques. which: 1 for all pairs, 2 for pairs with a usable event type."""
    by = [rates([p for p in pairs if p["technique"] == t]) for t in sorted({p["technique"] for p in pairs})]
    by = [r for r in by if r[which]]
    return sum(r[0] / r[which] for r in by) / len(by)


percent = lambda n, of: f"{100 * n / of:.1f}%" if of else "none"


def test():
    """Made-up rules, files and results, with the right answers worked out by hand."""
    rule = lambda name, technique, *ids: {"name": name, "techniques": [technique], "events": {"S": list(ids)}}
    file = lambda i, fmt, ids, *labels: {"file_id": i, "format": fmt, "labels": list(labels), "logs": {"S": dict.fromkeys(ids, 1)}}
    rules = [rule("a", "T1.001", 1), rule("b", "T1", 2), rule("c", "T2", 1), rule("d", "T2", 9), rule("e", "T2.003", 3), rule("g", "T1", 2)]
    files = [file("f1", "xml", [1], "T1.001"), file("f2", "text", [1, 2], "T1", "T2.002"), file("f3", "xml", [2], "T2"),
             file("f4", "json", [3], "T2"), file("f5", "xml", [7], "T1.001", "T1.002")]
    s = score(files, rules, {"a": {"f1": 5}, "b": {"f2": 1, "f3": 2}, "c": {"f1": 1}, "d": {}, "g": {}}, {"e"})
    of = lambda **want: rates([p for p in s["pairs"] if all(p[k] == v for k, v in want.items())])
    assert rates(s["pairs"]) == (2, 6, 4)  # f5 has two T1 labels but is one pair; f2 counts once for T1 and once for T2
    assert of(technique="T1") == (2, 3, 2) and of(technique="T2") == (0, 3, 2)
    assert abs(average(s["pairs"], 1) - 1 / 3) < 1e-9 and abs(average(s["pairs"], 2) - 1 / 2) < 1e-9
    assert of(format="xml") == (1, 3, 1) and of(format="text") == (1, 2, 2) and of(format="json") == (0, 1, 1)
    assert sorted(s["cross"]) == [("b", "f3"), ("c", "f1")]
    assert [r["group"] for r in s["rules"]] == [GROUPS[0], GROUPS[0], GROUPS[1], GROUPS[3], GROUPS[4], GROUPS[2]]
    assert [(r["own"], r["other"], r["readable"], r["readable_own"]) for r in s["rules"]] == [(1, 0, 2, 2), (1, 1, 2, 1), (0, 1, 2, 1), (0, 0, 0, 0), (0, 0, 1, 1), (0, 0, 2, 1)]
    assert [(p["file"], p["technique"]) for p in s["pairs"] if p["error"]] == [("f4", "T2")]
    assert [state(p, {}) for p in s["pairs"]] == ["detected", "detected", "", NO_TYPE, ERROR, NO_TYPE]

    class Fake:  # a cluster that fails once, then always for one rule
        host, calls = "host.example", collections.Counter()

        def run(self, q):
            self.calls[q] += 1
            if q == "bad" or (q == "slow" and self.calls[q] == 1):
                raise RuntimeError("no answer from host.example")
            return [{"FileId": "f1", "Events": 2}]
    out = attempt(Fake(), "slow", 0)
    assert out["rows"] == [{"FileId": "f1", "Events": 2}] and len(out["attempts"]) == 2 and "host" not in out["attempts"][0]["error"]
    assert "rows" not in attempt(Fake(), "bad", 0) and len(attempt(Fake(), "bad", 0)["attempts"]) == ATTEMPTS
    print("ok: the scoring gives the answers worked out by hand for the made-up results")


# ---------------------------------------------------------------- the run

stamp = lambda: f"{dt.datetime.now(dt.timezone.utc):%Y-%m-%dT%H:%M:%SZ}"
git = lambda *a: subprocess.run(["git", *a], cwd=ROOT, capture_output=True, encoding="utf-8", check=True).stdout.strip()


def frozen():
    """The hashes of the frozen files, if they are still those in PREREG.md at the tag."""
    text, table = git("show", "cases-v1:PREREG.md"), prereg.frozen()
    a, b = (text.index(m) for m in prereg.HASHES)
    if text[a + len(prereg.HASHES[0]):b].strip() != table:
        sys.exit("a frozen file differs from cases-v1")
    return dict(re.findall(r"\| `([^`]+)`[^|]*\| `([0-9a-f]{64})` \|", table))


def loaded(k):
    """Compare the table with data/heldout.yml again: rows, positions, times, fields and event types of every file."""
    import ingest
    fields = {f["file_id"]: [f["loaded"], f["fields_sent"]] for f in ingest.history("ingestion.json")[-1]["tables"]["HeldOut"]["files"]}
    x = ingest.compare(k, "HeldOut", ingest.plan()[1]["HeldOut"], fields)
    return {"files": len(x["files"]), "files_that_match": sum(f["ok"] for f in x["files"]), "rows": sum(f["loaded"] for f in x["files"]),
            "event_types_compared": x["event_types_compared"], "files_with_other_event_types": x["files_with_other_event_types"], "unexpected_files": x["unexpected_files"]}


good = lambda x: x["files"] == x["files_that_match"] and not x["files_with_other_event_types"] and not x["unexpected_files"]


def attempt(k, query, pause=PAUSE):
    """The query, unchanged, up to ATTEMPTS times. Every attempt is kept."""
    import phase0
    out = {"attempts": []}
    while "rows" not in out and len(out["attempts"]) < ATTEMPTS:
        if out["attempts"]:
            time.sleep(pause)
        one, start = {"started": stamp()}, time.perf_counter()
        try:
            out["rows"] = [{"FileId": r["FileId"], "Events": r["Events"]} for r in k.run(query)]
        except Exception as e:
            one["error"] = phase0.clean(f"{type(e).__name__}: {e}", k.host)[:600]
        one["seconds"] = round(time.perf_counter() - start, 1)
        out["attempts"].append(one)
    return out


def run(k, label=LABELS[0]):
    test()
    if (label == LABELS[0]) == bool(first()):
        sys.exit("the first complete run exists; a later run needs one of the labels: " + ", ".join(LABELS[1:]) if first() else "there is no first run yet, so no other label is possible")
    if git("status", "--porcelain", "--", ".", ":!evidence/rules"):
        sys.exit("commit everything first, so that the run belongs to a commit")
    out = {"label": label, "started": stamp(), "git_commit": git("rev-parse", "HEAD"), "tag_commit": git("rev-parse", "cases-v1^{commit}"),
           "frozen_sha256": frozen(), "table": loaded(k), "complete": False, "rules": {}}
    if not good(out["table"]):
        sys.exit(f"the table does not match data/heldout.yml, load it again: {out['table']}")
    print("table and frozen files match:", out["table"], flush=True)
    RUNS.mkdir(parents=True, exist_ok=True)
    path = RUNS / f"run-{re.sub('[-:]', '', out['started'])}.json"
    save = lambda: path.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")
    failed = 0
    try:
        for r in prereg.load("rules.yml")["rules"]:
            query = (prereg.QUERIES / f"{r['name']}.kql").read_text(encoding="utf-8")
            out["rules"][r["name"]] = {"query_sha256": hashlib.sha256(query.encode()).hexdigest(), **attempt(k, query)}
            save()
            failed = 0 if "rows" in out["rules"][r["name"]] else failed + 1
            print(r["name"], "ran" if not failed else "FAILED", flush=True)
            if failed == STOP:
                out["stopped"] = f"{STOP} rules in a row failed on every attempt"
                break
        else:
            out["complete"] = True
    except BaseException as e:
        out["stopped"] = type(e).__name__
        raise
    finally:
        out["finished"] = stamp()
        save()
    print(path.name, "complete" if out["complete"] else "PARTIAL", flush=True)
    return out["complete"]


def all_runs():
    return [(p.name, json.loads(p.read_text(encoding="utf-8"))) for p in sorted(RUNS.glob("run-*.json"))]


def first():
    return next(((n, r) for n, r in all_runs() if r["complete"] and r["label"] == LABELS[0]), None)


# ---------------------------------------------------------------- report

def results():
    files, rules, (name, r) = prereg.load("heldout.yml")["files"], prereg.load("rules.yml")["rules"], first()
    hits = {n: {x["FileId"]: x["Events"] for x in v["rows"]} for n, v in r["rules"].items() if "rows" in v}
    return files, rules, name, r, hits, score(files, rules, hits, set(r["rules"]) - set(hits))


def reasons():
    return yaml.safe_load(REASONS.read_text(encoding="utf-8")) if REASONS.exists() else {}


def state(p, why):
    """detected, or the reason for the miss. An empty text means that the reason still has to be written."""
    if p["fired"]:
        return "detected"
    return NO_TYPE if not p["usable"] else ERROR if p["error"] else why.get(f"{p['file']} {p['technique']}", {}).get("reason", "")


def table(head, rows, right=0):
    """right: number of columns, from the end, that hold numbers."""
    cell = lambda x: str(x).replace("|", "\\|")
    return ["| " + " | ".join(head) + " |", "|" + "---|" * (len(head) - right) + "---:|" * right, *("| " + " | ".join(map(cell, r)) + " |" for r in rows), ""]


def both(pairs):
    d, n, u = rates(pairs)
    return [d, n, percent(d, n), u, percent(d, u)]


def build():
    files, rules, name, r, hits, s = results()
    pairs, why = s["pairs"], reasons()
    d, n, u = rates(pairs)
    by_id = {f["file_id"]: f for f in files}
    techniques = sorted({p["technique"] for p in pairs})
    head = ["Detected", "Scored pairs", "Rate", "With a usable event type", "Rate over those"]
    attempts = sum(len(x["attempts"]) for x in r["rules"].values())
    out = ["# Rules on held-out data", "",
           f"Generated by `scripts/ruletest.py report` from the first complete run, [`evidence/rules/{name}`](../evidence/rules/{name}). Do not edit by hand.", "",
           "The 50 rules of [purple-detection-lab](https://github.com/dragonday3/purple-detection-lab), unchanged, as KQL on recordings from `splunk/attack_data` that they were not written on. "
           "The rules, files and metrics were fixed in [PREREG.md](../PREREG.md), section 3, before any rule was run. The code was written and the test was run with an AI assistant.", "",
           "## Result", "",
           f"**The rules detected {d} of {n} scored pairs, {percent(d, n)}. Over the {u} pairs where the file has an event type that a rule for the technique reads, that is {percent(d, u)}.**", "",
           *table(["", *head], [["All pairs", *both(pairs)]], 5),
           f"The plain average over the {len(techniques)} techniques is {100 * average(pairs, 1):.1f}% of all pairs and {100 * average(pairs, 2):.1f}% of the pairs with a usable event type.", "",
           "- A scored pair is one file with one parent technique it is labelled with. It is detected when at least one rule for that technique returns at least one event from the file.",
           "- That does not show that the rule matched the attack itself. Labels are folder names, and a file can hold other activity.",
           "- The recordings are of attacks and hold little normal activity. **They say nothing about false positives.**",
           "- Many files come from the same labs and tools, so the number of files overstates how varied the data is.", "",
           "## By technique", "", *table(["Technique", *head], [[t, *both([p for p in pairs if p["technique"] == t])] for t in techniques], 5),
           "## By file format", "", "The mapping for text files is new in this project; the detection lab had no such files.", "",
           *table(["Format", *head], [["both in one file (text and XML)" if "+" in x else x, *both([p for p in pairs if p["format"] == x])] for x in sorted({p["format"] for p in pairs}, key=lambda x: ("+" in x, x))], 5),
           "## Why pairs were missed", "",
           "The reasons come from the list in the plan and were chosen after the run. "
           f"\"{NO_TYPE.capitalize()}\" follows from the list of event types; the others were chosen from summaries of the events, which is a judgement. Large files were searched and summarised with queries, not read event by event. One pair gets one reason, the main one.", ""]
    count = collections.Counter((state(p, why) or "not yet given", p["technique"]) for p in pairs if not p["fired"])
    kinds = [x for x in [*LIST, "not yet given"] if any(k[0] == x for k in count)]
    out += table(["Technique", *kinds, "Missed"], [[t, *(count[x, t] for x in kinds), sum(count[x, t] for x in kinds)] for t in techniques]
                 + [["All", *(sum(count[x, t] for t in techniques) for x in kinds), sum(count.values())]], len(kinds) + 1)
    unseen = [p for p in pairs if why.get(f"{p['file']} {p['technique']}", {}).get("step_seen") is False]
    out += [f"\"{LIST[1].capitalize()}\" means that none of the technique's rules looks for this way of doing it. \"{LIST[2].capitalize()}\" means that a rule looks for something close, but its conditions leave these events out. "
            f"In {len(unseen)} of the pairs under \"{LIST[2]}\", the events that the rules read show no step of the technique at all, only things like start-up, set-up or unrelated activity. They stay in both rates as missed.", "",
            "Every pair, with the rules that fired or the reason, is in [rule-results-files.md](rule-results-files.md).", "",
            f"Known reader fault: in `{by_id[FAULT]['paths'][0].removeprefix('datasets/attack_techniques/')}` one event was merged into the event before it, so no rule could match it as an event of its own. This was found before the run and affects this file at most.", "",
            "## Alerts on other techniques", "",
            f"Rules fired on files that have none of their techniques in {len(s['cross'])} pairs of rule and file, on {len({i for _, i in s['cross']})} files. "
            "These are cross-technique alerts, not false positives: recordings often hold several techniques, and the folder name usually gives only one.", "",
            "## All 50 rules", "",
            *table(["Group", "Rules"], [[g, sum(x["group"] == g for x in s["rules"])] for g in GROUPS if g != "Error" or any(x["group"] == g for x in s["rules"])], 1),
            f"\"{GROUPS[2]}\" means that files with the rule's event type exist and it matched nothing. It does not prove that a rule is quiet. \"{GROUPS[3]}\" means that no file has its event type. It is not a failure, and not a sign of no false alarms.", "",
            *table(["Rule", "Group", "Files of its technique it fired on", "Other files it fired on", "Files with its event type", "Of those, its technique"],
                   [[x["rule"], x["group"], x["own"], x["other"], x["readable"], x["readable_own"]] for x in sorted(s["rules"], key=lambda x: (GROUPS.index(x["group"]), x["rule"]))], 4),
            "## Next to the detection lab's own result", "",
            f"On its own held-out set, the detection lab reported {LAB['detected']} of {LAB['files']} files, {percent(LAB['detected'], LAB['files'])}, and an average over 13 techniques of {LAB['average']} ([source]({LAB['url']})).", "",
            "**The two numbers cannot be compared directly.** The data is different, and so is the engine: Kusto here, an SQL engine there. The points in section 3.3 of the plan differ too: how a missing field is treated, dropped query parts without a log, and brute-force rules written from a template. "
            "A third of the files here are text exports, which the lab did not have.", "",
            "## Runs", "",
            *table(["Run", "Label", "Started", "Finished", "Commit", "Complete", "Rules with a result", "Attempts"],
                   [[f"[{n_}](../evidence/rules/{n_})", x["label"], x["started"], x["finished"], f"`{x['git_commit'][:7]}`", "yes" if x["complete"] else f"no: {x.get('stopped')}",
                     sum("rows" in v for v in x["rules"].values()), sum(len(v["attempts"]) for v in x["rules"].values())] for n_, x in all_runs()], 2),
            f"Before the first complete run, the table was compared with `data/heldout.yml` again: {r['table']['files_that_match']} of {r['table']['files']} files and {r['table']['rows']:,} rows match, and so do {r['table']['event_types_compared']:,} counts by event type. "
            f"The frozen files had the hashes in `cases-v1`. The {len(r['rules'])} rules needed {attempts} attempts."]
    rows = []
    for p in pairs:
        f, given = by_id[p["file"]], why.get(f"{p['file']} {p['technique']}", {})
        text = "; ".join(f"`{x}` ({hits[x][p['file']]:,})" for x in p["fired"]) or (state(p, why) or "not yet given") + (f": {'no step of the technique seen, ' if given.get('step_seen') is False else ''}{given['say']}" if given.get("say") else "")
        if p["file"] == FAULT:
            text += " **Known reader fault: one event of this file is merged into another.**"
        rows.append([p["technique"], f["paths"][0].removeprefix("datasets/attack_techniques/"), f"`{p['file']}`", f["format"], "**yes**" if p["fired"] else "no", text])
    detail = ["# Rules on held-out data: every scored pair", "", f"Generated by `scripts/ruletest.py report` from `evidence/rules/{name}` and `data/miss-reasons.yml`. Do not edit by hand. The summary is in [rule-results.md](rule-results.md).", "",
              "The number after a rule is how many events it returned. For the three brute-force rules it is the number of events that complete a burst. Paths are below `datasets/attack_techniques/`; a file stored under several paths is shown with the first.", "",
              *table(["Technique", "File", "FileId", "Format", "Detected", "Rules that fired, or reason for the miss"], sorted(rows)),
              "## Alerts on other techniques", "", *table(["Rule", "File", "Labels", "Events"],
                  sorted([x, by_id[i]["paths"][0].removeprefix("datasets/attack_techniques/"), ", ".join(by_id[i]["labels"]), f"{hits[x][i]:,}"] for x, i in s["cross"]), 1)]
    return "\n".join(out) + "\n", "\n".join(detail).rstrip() + "\n"


def report():
    for path, text in zip((REPORT, PER_FILE), build()):
        path.write_text(text, encoding="utf-8", newline="\n")


# ---------------------------------------------------------------- check

def check():
    import cases
    test()
    if not first():
        return print("no complete run yet")
    bad, why = [], reasons()
    frozen()
    files, rules, name, r, hits, s = results()
    known = {f["file_id"]: f for f in files}
    if r["frozen_sha256"] != frozen() or not good(r["table"]) or list(r["rules"]) != [x["name"] for x in rules]:
        bad.append("the first run does not belong to the frozen files, or a rule is missing")
    for x in rules:
        if r["rules"][x["name"]]["query_sha256"] != x["query_sha256"]:
            bad.append(f"{x['name']}: another query was run")
        for i, events in hits.get(x["name"], {}).items():
            # A rule cannot return more events than the file has of the types it reads.
            if i not in known or not 0 < events <= sum(known[i]["logs"].get(c, {}).get(e, 0) for c, ids in x["events"].items() for e in ids):
                bad.append(f"{x['name']}: impossible count for file {i}")
    need = {f"{p['file']} {p['technique']}" for p in s["pairs"] if not p["fired"] and p["usable"] and not p["error"]}
    bad += [f"reason missing: {x}" for x in sorted(need - set(why))] + [f"reason for a pair that needs none: {x}" for x in sorted(set(why) - need)]
    bad += [f"{x}: not a registered reason: {v['reason']}" for x, v in why.items() if v["reason"] not in LIST[1:-1]]
    text = "".join(cases.strings(why))
    if cases.redact(text) != text:
        bad.append("something that looks like a secret in the reasons")
    for path, now in zip((REPORT, PER_FILE), build()):
        if not path.exists() or path.read_text(encoding="utf-8") != now:
            bad.append(f"{path.name} is out of date")
    print("\n".join(bad) or f"ok: {name}, {len(s['pairs'])} pairs, {len(need)} written reasons, reports up to date")
    return not bad


if __name__ == "__main__":
    command, rest = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    if command == "run" and set(rest) <= set(LABELS):
        import ingest, phase0, traceback
        try:
            done = run(ingest.Cluster(), *rest)
        except Exception:  # error texts can name the cluster or the account
            sys.exit(phase0.clean(traceback.format_exc(), phase0.setting("KUSTO_CLUSTER").rstrip("/").removeprefix("https://")))
        sys.exit(not done)
    elif command in ("test", "report"):
        globals()[command]()
    elif command == "check":
        sys.exit(check() is False)
    else:
        sys.exit(__doc__)
