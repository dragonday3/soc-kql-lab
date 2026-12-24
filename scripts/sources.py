"""Catalogue every candidate dataset file: pinned commit, size, sha256 and event dates.

Run with the project's virtual environment (.venv):
  sources.py build                 download, hash, date-check, write data/sources.yml and docs/sources.md
  sources.py verify [source ...]   download again and compare with data/sources.yml
  sources.py report                rewrite docs/sources.md from data/sources.yml
  sources.py selftest              offline checks

Files are held in memory while they are read and never written to disk. Only timestamps, log type
and hashes are extracted, so building the catalogue does not show what the held-out events contain.
"""
import collections, datetime as dt, hashlib, io, pathlib, re, sys, tarfile, threading, zipfile
from concurrent.futures import ThreadPoolExecutor

import requests, yaml
from evtx import PyEvtxParser

ROOT = pathlib.Path(__file__).resolve().parent.parent
CATALOGUE, REPORT = ROOT / "data" / "sources.yml", ROOT / "docs" / "sources.md"
MAX_LFS = 25_000_000  # chosen from the list of file sizes, not from content; keeps ingestion practical on a small PC
STRAY_DAYS = 30
TECHNIQUES = "T1003 T1021 T1047 T1053 T1059 T1070 T1098 T1110 T1136 T1543 T1547 T1558 T1562".split()
LAB = "https://raw.githubusercontent.com/dragonday3/purple-detection-lab/{}/data/manifest.yml"
LAB_COMMIT = "dacc18db771bc417dad28c212119599e287df98d"

BITS = r"(?i)(T1197|bitsadmin|bitsjob|bits_|bits-|bits job).*\.evtx$"

# select: (role, path regex); the first match wins
SOURCES = {
    "attack_data": dict(
        repo="splunk/attack_data", commit="5950536c6392deaf5332da997ce41c48f4ac4e05", licence="Apache-2.0", lfs=True,
        select=[("excluded", r"^datasets/attack_techniques/T1197/atomic_red_team/windows-sysmon\.log$"),
                ("excluded", r"/T1059\.001/powershell_script_block_logging/sbl_xml\.log$"),
                ("rules", r"^datasets/attack_techniques/(%s)(\.\d+)?/.+\.(log|json)$" % "|".join(TECHNIQUES)),
                ("cases", r"^datasets/(apt_simulations/.+|malware/conti/(conti_leak|inf1))/windows-[^/]+\.log$")]),
    "otrf": dict(
        repo="OTRF/Security-Datasets", commit="d9d40ef123d2c87d5d3df28c96bcab4f0faccc87", licence="MIT",
        select=[("cases", r"^datasets/compound/(apt29/day\d/apt29_[^/]+\.zip|windows/apt3/[^/]+\.tar\.gz|GoldenSAMLADFSMailAccess/[^/]+\.Zip"
                          r"|LSASS_campaign_\d+/(?!.*(pcapng|zeek))[^/]+\.zip|Log4Shell/(?!pcap)[^/]+\.zip)$")]),
    "evtx_to_mitre": dict(
        repo="mdecrevoisier/EVTX-to-MITRE-Attack", commit="474856008f037ccd42753f02a631b42690195829", licence="CC0-1.0",
        select=[("excluded", BITS), ("cases", r"(?i)\.evtx$")]),
    "evtx_attack_samples": dict(
        repo="sbousseaden/EVTX-ATTACK-SAMPLES", commit="4ceed2f4706daf601c212a8f91c113dd85349a2c", licence="GPL-3.0",
        select=[("excluded", BITS), ("reference", r"(?i)\.evtx$")]),
}
ROLES = {
    "rules": "candidate held-out files for the detection rules",
    "cases": "candidate files for investigations; never used to test the rules",
    "reference": "catalogued only; downloaded at run time if ever needed, never copied here",
    "excluded": "T1197 (BITS jobs) was seen in Phase 0, so files on that technique are excluded in every source; one T1059.001 file was partly seen in Phase 1. Kept out of every case and every held-out result",
}
PATTERNS = [  # one match per event
    ("xml", re.compile(rb"(?s)<Event[\s>](?:(?!<Event[\s>]).)*?<TimeCreated\s+SystemTime\s*=\s*['\"](\d{4}-\d\d-\d\d)")),
    ("text", re.compile(rb"^(\d\d/\d\d/\d{4}) \d\d:\d\d:\d\d [AP]M\r?$", re.M)),
    ("json EventTime", re.compile(rb'"EventTime"\s*:\s*"(\d{4}-\d\d-\d\d)')),
    ("json TimeCreated", re.compile(rb'"TimeCreated"\s*:\s*"(\d{4}-\d\d-\d\d)')),
    ("json TimeGenerated", re.compile(rb'"TimeGenerated[^"]*"\s*:\s*"(\d{4}-\d\d-\d\d)')),
    ("json Timestamp", re.compile(rb'"[Tt]imestamp"\s*:\s*"(\d{4}-\d\d-\d\d)')),
    ("json @timestamp", re.compile(rb'"@timestamp"\s*:\s*"(\d{4}-\d\d-\d\d)')),
]
NOTES = """How to read the flags (written by hand, from dates and file names only):

- **T1197** is the clearest misfit: two events dated years after a single-day recording. Phase 0 showed they also point to `example.invalid`, a reserved name that cannot exist.
- **`snapattack.log`** files are small and spread over many dates, which fits several separate captures collected in one file.
- **Large files with a second block of dates** (for example T1003.001 and T1562.001 `windows-sysmon.log`) look like a later recording added to the same file.
- **Files with one or a few late events** have no explanation in the date data. They need a decision before use.

The dates in the source's own metadata do not settle this. They describe the folder, and files are added to old folders for years.

Phase 2 must fix one rule for flagged events (keep, drop or report separately) before any of these files is queried.""".split("\n")
FOLDER_NOTES = """Most of these look like separate recordings added to one folder over time, so a mixed folder is not an error by itself.

The case candidate `malware/conti/conti_leak/windows-security.log` does not fit its scenario: its events are from August 2024, while the other logs and the folder's own description are from August 2021. It must not be used as part of the Conti timeline.""".split("\n")
local = threading.local()


def get(url):
    if not hasattr(local, "s"):
        local.s = requests.Session()
        local.s.headers["User-Agent"] = "python-requests"
    for attempt in range(4):
        try:
            r = local.s.get(url, timeout=60)
            if r.status_code < 500 and r.status_code != 429:
                r.raise_for_status()
                return r.content
        except (requests.ConnectionError, requests.Timeout):
            pass
        threading.Event().wait(2 ** attempt)
    raise RuntimeError("download failed: " + url)


def raw(src, path, lfs=False):
    host = "media.githubusercontent.com/media" if lfs else "raw.githubusercontent.com"
    return get(f"https://{host}/{src['repo']}/{src['commit']}/{requests.utils.quote(path)}")


def evtx_days(blob):
    """Uses each event's own TimeCreated: record headers in exported files can hold an empty or stale time."""
    xml = "\n".join(r["data"] for r in PyEvtxParser(io.BytesIO(blob)).records())
    return text_days([io.BytesIO(xml.encode())])[1]


def text_days(streams, chunk=-1):
    """(timestamp format, events per day, looks like a Windows event log)

    XML and text events can share one file, so both are counted. JSON keys are alternatives: the first found is used.
    chunk: bytes to read at a time, for large one-line-per-event archives; -1 reads each file whole.
    """
    found, windows, linux = {n: collections.Counter() for n, _ in PATTERNS}, False, False
    for stream in streams:
        tail, more = b"", True
        while more:
            data = stream.read(chunk)
            more, block = bool(data) and chunk > 0, tail + data
            cut = block.rfind(b"\n") + 1 if more else len(block)
            block, tail = block[:cut], block[cut:]
            windows = windows or (b"schemas.microsoft.com/win/2004/08/events" in block or re.search(rb"^LogName=", block, re.M) is not None
                                  or (b'"Channel"' in block and b'"EventID"' in block))
            linux = linux or b"Linux-Sysmon" in block
            for name, rx in PATTERNS:
                found[name].update(rx.findall(block))
    names = [n for n in ("xml", "text") if found[n]] or [n for n, _ in PATTERNS if found[n]][:1]
    iso = lambda d: f"{d[6:]}-{d[:2]}-{d[3:5]}" if "/" in d else d
    days = collections.Counter()
    for n in names:
        for d, count in found[n].items():
            days[iso(d.decode())] += count
    return " + ".join(names) or "none", days, windows and not linux


def dates(path, blob):
    low = path.lower()
    if low.endswith(".evtx"):
        return "evtx", evtx_days(blob), True
    if low.endswith(".zip"):
        z = zipfile.ZipFile(io.BytesIO(blob))
        return text_days((z.open(n) for n in z.namelist() if not n.endswith("/") and "__MACOSX" not in n), 4 << 20)
    if low.endswith(".tar.gz"):
        t = tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz")
        return text_days((t.extractfile(m) for m in t if m.isfile()), 4 << 20)
    return text_days([io.BytesIO(blob)])


def summarise(days):
    """Median event day, first, last, and events more than STRAY_DAYS from the median."""
    if not days:
        return {"events": 0}
    total, seen = sum(days.values()), 0
    for median in sorted(days):
        seen += days[median]
        if seen * 2 >= total:
            break
    far = lambda d: abs((dt.date.fromisoformat(d) - dt.date.fromisoformat(median)).days) > STRAY_DAYS
    out = {"events": total, "first": min(days), "median": median, "last": max(days)}
    stray = {d: days[d] for d in sorted(days) if far(d)}
    return {**out, "stray": stray} if stray else out


def scan(src, role, path):
    entry = {"path": path, "role": role}
    if src.get("lfs"):
        blob = raw(src, path)
        m = re.match(rb"version https://git-lfs\S*\s+oid sha256:(\w{64})\s+size (\d+)", blob)
        if m and int(m[2]) > MAX_LFS and role == "rules":
            return {**entry, "size": int(m[2]), "skipped": "over size limit"}
        if m:
            blob = raw(src, path, lfs=True)
            if hashlib.sha256(blob).hexdigest() != m[1].decode():
                raise RuntimeError("LFS hash mismatch: " + path)
        else:
            entry["lfs"] = False
    else:
        blob = raw(src, path)
    entry.update(size=len(blob), sha256=hashlib.sha256(blob).hexdigest())
    fmt, days, windows = dates(path, blob)
    if role == "rules" and not windows:
        return {**entry, "skipped": "not recognised as a Windows event log"}
    return {**entry, "format": fmt, **summarise(days)}


def build():
    catalogue = {}
    for name, src in SOURCES.items():
        tree = requests.get(f"https://api.github.com/repos/{src['repo']}/git/trees/{src['commit']}?recursive=1", timeout=60)
        tree.raise_for_status()
        if tree.json()["truncated"]:
            sys.exit("file list truncated: " + name)
        jobs = []
        for node in tree.json()["tree"]:
            role = next((r for r, rx in src["select"] if re.search(rx, node["path"])), None)
            if node["type"] == "blob" and role:
                jobs.append((role, node["path"]))
        with ThreadPoolExecutor(8) as ex:
            files = list(ex.map(lambda j: scan(src, *j), jobs))
        catalogue[name] = {k: src[k] for k in ("repo", "commit", "licence")}
        catalogue[name]["files"] = [f for f in files if "skipped" not in f]
        catalogue[name]["skipped"] = [f for f in files if "skipped" in f]
        print(name, len(catalogue[name]["files"]), "files,", len(catalogue[name]["skipped"]), "skipped", flush=True)
    lab = yaml.safe_load(get(LAB.format(LAB_COMMIT)))
    lab_hashes = {f["sha256"]: s for s, v in lab["sources"].items() for f in v["files"]}
    for src in catalogue.values():
        for f in src["files"]:
            if f["sha256"] in lab_hashes:
                f["in_detection_lab"] = lab_hashes[f["sha256"]]
    CATALOGUE.parent.mkdir(exist_ok=True)
    with CATALOGUE.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write("# Generated by scripts/sources.py build. Do not edit by hand.\n")
        for name, src in catalogue.items():
            fh.write(f"{name}:\n")
            for k in ("repo", "commit", "licence"):
                fh.write(f"  {k}: {src[k]}\n")
            for k in ("files", "skipped"):
                fh.write(f"  {k}:{'' if src[k] else ' []'}\n")
                for f in src[k]:
                    fh.write("  - " + yaml.safe_dump(f, default_flow_style=True, sort_keys=False, width=10**6, allow_unicode=True))
    report()


def verify(names):
    catalogue, bad, total = yaml.safe_load(CATALOGUE.read_text(encoding="utf-8")), 0, 0
    for name in names or catalogue:
        src = catalogue[name]
        def check(f):
            blob = raw(src, f["path"], lfs=SOURCES[name].get("lfs", False) and f.get("lfs", True))
            return len(blob) == f["size"] and hashlib.sha256(blob).hexdigest() == f["sha256"]
        with ThreadPoolExecutor(6) as ex:
            for f, ok in zip(src["files"], ex.map(check, src["files"])):
                total += 1
                if not ok:
                    bad += 1
                    print("MISMATCH", name, f["path"])
    print("verified", total, "files,", bad, "mismatches")
    sys.exit(bool(bad))


def report():
    cat = yaml.safe_load(CATALOGUE.read_text(encoding="utf-8"))
    mb = lambda n: f"{n / 1e6:,.1f}"
    L = ["# Candidate dataset files", "",
         "Generated by `scripts/sources.py` from `data/sources.yml`. Do not edit by hand. Licences and credits are in [licences.md](licences.md).", "",
         "Candidates only: Phase 2 picks the final cases and held-out files and records them before any of them is queried.", "",
         "| Source | Commit | Licence | Role | Files | MB |", "|---|---|---|---|---|---|"]
    for s in cat.values():
        for role in ROLES:
            fs = [f for f in s["files"] if f["role"] == role]
            if fs:
                L.append(f"| [{s['repo']}](https://github.com/{s['repo']}) | `{s['commit'][:10]}` | {s['licence']} | {role} | {len(fs)} | {mb(sum(f['size'] for f in fs))} |")
    L += ["", "Roles:", "", *[f"- **{k}**: {v}." for k, v in ROLES.items()], ""]
    rules, skipped = [f for f in cat["attack_data"]["files"] if f["role"] == "rules"], cat["attack_data"]["skipped"]
    L += ["## Rule candidates by technique", "",
          "The 13 parent techniques are the ones the detection lab pre-registered. "
          f"Every `.log` or `.json` file under them was considered; files over {MAX_LFS // 10**6} MB or not recognised as Windows event logs were skipped, and are listed by path in `data/sources.yml`. Four skipped files have Windows names: three are empty, and `T1003.002/atomic_red_team/windows-security_ssa.log` holds records already converted to normalised fields, not raw Windows events.", "",
          "| Technique | Files | MB | Skipped: size | Skipped: not recognised as Windows |", "|---|---|---|---|---|"]
    tech = lambda f: f["path"].split("/")[2].split(".")[0]
    for t in TECHNIQUES:
        a, b = [f for f in rules if tech(f) == t], collections.Counter(f["skipped"] for f in skipped if tech(f) == t)
        L.append(f"| {t} | {len(a)} | {mb(sum(f['size'] for f in a))} | {b['over size limit']} | {b['not recognised as a Windows event log']} |")
    every = [(n, f) for n, s in cat.items() for f in s["files"]]
    stray, undated = [(n, f) for n, f in every if "stray" in f], [(n, f) for n, f in every if not f["events"]]
    L += ["", "## Event dates", "",
          f"Every file in the first table was read. An event is flagged when it is more than {STRAY_DAYS} days from its file's median event day. "
          "A flag means the date does not fit the rest of the file, not that the event is proven false; "
          "events added with plausible dates would not be caught, and a file whose events are all misdated only shows in the folder table below.", "",
          f"{len(every)} files checked, {len(stray)} with flagged events, {len(undated)} with no readable event date.", ""]
    if stray:
        L += ["| Source | Role | File | Events | Median day | Flagged | Flagged days |", "|---|---|---|---|---|---|---|"]
        for n, f in stray:
            d = list(f["stray"])
            L.append(f"| {n} | {f['role']} | `{f['path']}` | {f['events']} | {f['median']} | {sum(f['stray'].values())} | {d[0] if len(d) == 1 else f'{d[0]} to {d[-1]} ({len(d)} days)'} |")
        L += ["", *NOTES, ""]
    folders = collections.defaultdict(list)
    for n, f in every:
        if not n.startswith("evtx"):
            folders[n, f["role"], f["path"].rsplit("/", 1)[0]].append(f)
    gap = lambda fs: (dt.date.fromisoformat(max(f["median"] for f in fs)) - dt.date.fromisoformat(min(f["median"] for f in fs))).days
    mixed = {k: v for k, v in folders.items() if gap(v) > STRAY_DAYS}
    L += ["### Folders with files from different dates", "",
          f"{len(mixed)} of {len(folders)} folders hold files whose median days are more than {STRAY_DAYS} days apart. "
          "The EVTX sources are left out because each of their files is a separate capture.", "",
          "| Source | Role | Folder | Median days of its files |", "|---|---|---|---|"]
    for (n, role, folder), fs in mixed.items():
        c = collections.Counter(f["median"] for f in fs)
        L.append(f"| {n} | {role} | `{folder}` | {', '.join(d + (f' ({c[d]} files)' if c[d] > 1 else '') for d in sorted(c))} |")
    L += ["", *FOLDER_NOTES, ""]
    if undated:
        L += ["No readable event date:", "", *[f"- {n}: `{f['path']}`" for n, f in undated], ""]
    same = collections.defaultdict(list)
    for n, f in every:
        same[f["sha256"]].append(f"{n}: `{f['path']}`")
    dup = [v for v in same.values() if len(v) > 1]
    L += ["## Repeated files", "", f"{len(dup)} groups of files have identical content. Some sit under different techniques, so the same events would be counted more than once with different labels. Phase 2 must fix one rule for repeated files before scoring.", ""]
    L += [f"- {' = '.join(v)}" for v in dup] + ([""] if dup else [])
    over = collections.Counter((n, f["role"], f["in_detection_lab"]) for n, f in every if "in_detection_lab" in f)
    L += ["## Files the detection lab already used", "",
          f"Compared by sha256 (byte-identical files only; the same recording in another format would not show) with the detection lab's `data/manifest.yml` at `{LAB_COMMIT[:10]}`.", "",
          "| Source here | Role here | Source in the detection lab | Identical files |", "|---|---|---|---|",
          *[f"| {n} | {r} | {s} | {c} |" for (n, r, s), c in over.items()], "",
          f"Rule candidates already used there: {sum('in_detection_lab' in f for f in rules)}.", ""]
    REPORT.parent.mkdir(exist_ok=True)
    REPORT.write_text("\n".join(L), encoding="utf-8", newline="\n")
    print("wrote", REPORT)


def selftest():
    days = collections.Counter({"2021-03-30": 128, "2026-11-11": 2})
    assert summarise(days)["stray"] == {"2026-11-11": 2} and summarise(days)["median"] == "2021-03-30"
    assert "stray" not in summarise(collections.Counter({"2021-03-30": 5, "2021-04-10": 1}))
    xml = b"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><TimeCreated SystemTime='2021-03-30T1'/></Event>\n"
    assert dates("a.log", xml * 3) == ("xml", {"2021-03-30": 3}, True)
    assert dates("a.log", xml * 60000)[1] == {"2021-03-30": 60000}, "events lost at a read boundary"
    assert dates("a.log", b"11/03/2020 03:38:41 PM\r\nLogName=Security\r\n") == ("text", {"2020-11-03": 1}, True)
    text = b"11/03/2020 03:38:41 PM\r\nLogName=Security\r\n"
    assert dates("a.log", xml * 2 + text) == ("xml + text", {"2021-03-30": 2, "2020-11-03": 1}, True)
    assert dates("a.log", xml.replace(b"</Event>", b"<TimeCreated SystemTime='2021-03-30T1'/></Event>"))[1] == {"2021-03-30": 1}
    assert dates("a.json", b'{"EventTime":"2020-10-08 1","EventID":1,"Channel":"Security"}\n') == ("json EventTime", {"2020-10-08": 1}, True)
    assert dates("a.log", xml[:-1].replace(b"<Time", b"Linux-Sysmon<Time")) == ("xml", {"2021-03-30": 1}, False)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("x.json", '{"@timestamp":"2020-05-02T01","EventTime":"2020-05-01 22:55"}\n')
    assert dates("a.zip", buf.getvalue())[:2] == ("json EventTime", {"2020-05-01": 1})
    print("selftest ok")


if __name__ == "__main__":
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "verify":
        verify(sys.argv[2:])
    elif command in ("build", "report", "selftest"):
        globals()[command]()
    else:
        sys.exit(__doc__)
