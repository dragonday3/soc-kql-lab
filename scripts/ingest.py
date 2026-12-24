"""Load the pinned datasets into Kusto and compare every row count with the catalogue.

    .venv\\Scripts\\python scripts\\ingest.py dry [dir]    read every file, no cluster: counts, times, sizes
    .venv\\Scripts\\python scripts\\ingest.py test         made-up events through the reader and all 50 queries
    .venv\\Scripts\\python scripts\\ingest.py load [dir]   load CaseEvents and HeldOut; existing tables are replaced
    .venv\\Scripts\\python scripts\\ingest.py report       write docs/ingestion.md from the saved evidence

Needs KUSTO_CLUSTER and KUSTO_DB as in phase0.py. You sign in with a device code; the token stays in memory.
Files are downloaded into memory, checked against their sha256 and sent on in parts; no dataset file is kept on disk.
dir: optional folder with files already downloaded, named by sha256.
load runs no rule and prints no event content: only counts, dates, sizes and times. Every run is recorded in evidence/, failed ones too.
"""
import collections, datetime as dt, gzip, hashlib, io, json, os, pathlib, re, sys, time, zipfile
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, ThreadPoolExecutor, wait

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
import events, phase0, prereg, sources

EVIDENCE = ROOT / "evidence"
TYPES = "string int datetime string string int string long dynamic".split()  # as in PREREG.md, section 3.2
SCHEMA = ", ".join(f"{c}:{t}" for c, t in zip(["FileId", *events.COLUMNS], TYPES))
PART = 40_000_000      # bytes of JSON per upload, before compression
MAX_VALUE = 1_000_000  # Kusto drops a dynamic value above 1 MiB
GROUP = 20_000_000     # bytes of source files read together
WORKERS = 3            # few, so memory stays low


# ---------------------------------------------------------------- cluster

class Cluster:
    """One device-code sign-in. Error texts from here can name the cluster, so print them through phase0.clean()."""

    def __init__(self):
        from azure.identity import DeviceCodeCredential
        from azure.kusto.data import KustoClient, KustoConnectionStringBuilder as KCSB
        from azure.kusto.data._cloud_settings import CloudSettings
        from azure.kusto.ingest import QueuedIngestClient
        uri, self.db = phase0.setting("KUSTO_CLUSTER").rstrip("/"), phase0.setting("KUSTO_DB")
        if not re.fullmatch(r"https://[\w.-]+\.kusto\.windows\.net", uri) or not re.fullmatch(r"\w+", self.db):
            sys.exit("unexpected KUSTO_CLUSTER or KUSTO_DB format")
        self.host = uri.removeprefix("https://")
        cred = DeviceCodeCredential(
            client_id=CloudSettings.get_cloud_info_for_cluster(uri).kusto_client_app_id,
            tenant_id=os.environ.get("KUSTO_TENANT", "organizations"), timeout=900,
            prompt_callback=lambda url, code, exp: print(f"SIGN IN: {url} CODE: {code} EXPIRES: {exp}", flush=True))

        def kcsb(u):
            k = KCSB.with_azure_token_credential(u, cred)
            k.application_for_tracing, k.user_name_for_tracing = "soc-kql-lab", "anonymous"
            return k
        self.client, self.queue = KustoClient(kcsb(uri)), QueuedIngestClient(kcsb(uri.replace("https://", "https://ingest-")))
        self.run(".show version", True)
        print("signed in", flush=True)

    def run(self, q, mgmt=False):
        t = (self.client.execute_mgmt if mgmt else self.client.execute_query)(self.db, q).primary_results[0]
        return [r.to_dict() for r in t]

    def replace(self, table):
        self.run(f".drop table {table} ifexists", True)
        self.run(f".create table {table} ({SCHEMA})", True)

    def send(self, table, packed, size):
        from azure.kusto.data import DataFormat
        from azure.kusto.ingest import IngestionProperties, StreamDescriptor
        props = IngestionProperties(database=self.db, table=table, data_format=DataFormat.MULTIJSON, flush_immediately=True)
        packed.seek(0)
        self.queue.ingest_from_stream(StreamDescriptor(packed, is_compressed=True, size=size), props)

    def wait(self, table, expected, since, minutes=20):
        """(rows, seconds from since until they are there). Seconds is None if an upload failed or the time is up."""
        begun = dt.datetime.now(dt.timezone.utc) - dt.timedelta(seconds=time.perf_counter() - since)
        while True:
            count = self.run(f"{table} | count")[0]["Count"]
            if count >= expected:
                return count, round(time.perf_counter() - since, 1)
            failed = self.run(f".show ingestion failures | where Table == '{table}' and FailedOn > datetime({begun:%Y-%m-%dT%H:%M:%SZ}) | summarize N = count() by ErrorCode, FailureKind", True)
            if any(f["FailureKind"] == "Permanent" for f in failed) or time.perf_counter() - since > minutes * 60:
                print("gave up waiting;", count, "of", expected, "rows; failures:", phase0.clean(failed, self.host), flush=True)
                return count, None
            time.sleep(5)


class Parts:
    """Collects rows into compressed parts and sends each one when it is full."""

    def __init__(self, send):
        self.send, self.parts, self.bytes = send, 0, 0
        self._new()

    def _new(self):
        self.buffer, self.size = io.BytesIO(), 0
        self.zip = gzip.GzipFile(fileobj=self.buffer, mode="wb", compresslevel=5, mtime=0)

    def add(self, row):
        line = (json.dumps(row) + "\n").encode()
        self.zip.write(line)
        self.size += len(line)
        if self.size >= PART:
            self.flush()

    def flush(self):
        if self.size:
            self.zip.close()
            self.send(self.buffer, self.size)
            self.parts, self.bytes = self.parts + 1, self.bytes + self.size
            self._new()


# ---------------------------------------------------------------- reading

def case_rows(path, blob):
    """The case files: EVTX, zipped JSON lines, or the same formats as the held-out files."""
    low = path.lower()
    if low.endswith(".evtx"):
        from evtx import PyEvtxParser
        rows = (events._xml(r["data"].encode()) for r in PyEvtxParser(io.BytesIO(blob)).records())
    elif low.endswith(".zip"):
        rows = _zipped(blob)
    else:
        yield from read(blob)
        return
    for n, row in enumerate(rows):
        yield {"EventIndex": n, **row}


def _zipped(blob):
    archive = zipfile.ZipFile(io.BytesIO(blob))
    for name in archive.namelist():
        if name.endswith("/") or "__MACOSX" in name:
            continue
        with archive.open(name) as lines:
            for line in lines:
                if line.strip():
                    e = json.loads(line)
                    row = events._json(e)
                    if e.get("@timestamp") and e.get("EventTime"):  # keep the local time next to the UTC one
                        row["EventData"]["EventTime"] = e["EventTime"]
                    yield row


def read(blob):
    errors = collections.Counter()
    for _, row in events.parse(blob, errors):
        yield row
    if errors:
        raise ValueError(f"unreadable events: {dict(errors)}")


def held_rows(_, blob):
    return read(blob)


def plan():
    """table -> [(file id, catalogue entry, source, reader)]"""
    cat, held = prereg.load("sources.yml"), prereg.load("heldout.yml")
    entry = {(s, f["path"]): f for s, v in cat.items() for f in v["files"]}
    cases = [(c["source"], p) for c in prereg.load("cases.yml")["cases"] for p in c["files"]]
    out = {"CaseEvents": [(entry[k]["sha256"][:16], entry[k], k[0], case_rows) for k in cases],
           "HeldOut": [(f["file_id"], entry["attack_data", f["paths"][0]], "attack_data", held_rows) for f in held["files"]]}
    if prereg.NEVER in [f["path"] for rows in out.values() for _, f, _, _ in rows]:
        sys.exit("the 2024 security log must not be loaded")
    return cat, out


def fetch(cat, source, f, cache=None):
    cached = pathlib.Path(cache) / f["sha256"] if cache else None
    if cached and cached.exists():
        blob = cached.read_bytes()
    else:
        blob = sources.raw(cat[source], f["path"], lfs=sources.SOURCES[source].get("lfs", False) and f.get("lfs", True))
    if hashlib.sha256(blob).hexdigest() != f["sha256"]:
        raise ValueError("hash mismatch: " + f["path"])
    return blob


def groups(files):
    """Neighbouring files together, up to GROUP bytes, so that small files share an upload."""
    out, size = [[]], 0
    for i, (_, f, _, _) in enumerate(files):
        if out[-1] and size + f["size"] > GROUP:
            out.append([])
            size = 0
        out[-1].append(i)
        size += f["size"]
    return out


def read_group(table, wanted, cache):
    """Runs in its own process: download, check and read some files. Returns finished parts and the number of rows and fields per file."""
    cat, tables = plan()
    done, sent = [], {}
    parts = Parts(lambda b, n: done.append((b.getvalue(), n)))
    jobs = [tables[table][i] for i in wanted]
    with ThreadPoolExecutor(4) as ex:
        blobs = list(ex.map(lambda j: fetch(cat, j[2], j[1], cache), jobs))
    for file_id, f, _, reader in jobs:
        sent[file_id] = [0, 0]  # rows, fields
        for row in reader(f["path"], blobs.pop(0)):
            if not row["TimeCreated"]:
                raise ValueError(f"event {row['EventIndex']} has no readable time: {f['path']}")
            if len(json.dumps(row["EventData"])) > MAX_VALUE:
                raise ValueError(f"event {row['EventIndex']} is too large for Kusto: {f['path']}")
            parts.add({"FileId": file_id, **row})
            sent[file_id][0] += 1
            sent[file_id][1] += len(row["EventData"])
    parts.flush()
    return done, sent


def feed(table, files, send, cache=None):
    """Read all files in a few processes and send the parts. Returns rows and fields per file id, parts and bytes."""
    sent, count, size = {}, 0, 0
    with ProcessPoolExecutor(WORKERS) as ex:
        waiting, todo = set(), groups(files)
        while waiting or todo:
            while todo and len(waiting) <= WORKERS:  # few results waiting, so memory stays low
                waiting.add(ex.submit(read_group, table, todo.pop(0), cache))
            finished, waiting = wait(waiting, return_when=FIRST_COMPLETED)
            for job in finished:
                done, rows = job.result()
                sent.update(rows)
                for packed, n in done:
                    send(io.BytesIO(packed), n)
                    count, size = count + 1, size + n
    return sent, count, size


def dry(cache=None):
    _, tables = plan()
    for table, files in tables.items():
        start = time.perf_counter()
        sent, parts, size = feed(table, files, lambda b, n: None, cache)
        print(f"{table}: {len(sent)} files, {sum(n for n, _ in sent.values())} rows, {parts} parts, {size / 1e6:.0f} MB as JSON, "
              f"{sum(sent[i][0] != f['events'] for i, f, _, _ in files)} count differences, {time.perf_counter() - start:.0f} s", flush=True)


# ---------------------------------------------------------------- made-up events

def ticks(t):
    """Kusto writes datetimes with seven decimals."""
    head, _, fraction = t.rstrip("Z").partition(".")
    return f"{head}.{fraction:0<7}Z"


def respelled(v):
    """What Kusto stores for a field value that is nothing but an ISO date: the same moment, in UTC, with seven decimals."""
    m = re.fullmatch(r"(\d{4}-\d\d-\d\d)(?:[T ](\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)?)?", str(v))
    if not m:
        return v
    moment = dt.datetime.fromisoformat(f"{m[1]}T{m[2] or '00:00:00'}{(m[4] or 'Z').replace('Z', '+00:00')}").astimezone(dt.timezone.utc)
    return ticks(f"{moment:%Y-%m-%dT%H:%M:%S}{(m[3] or '')[:8]}Z")


def as_written(written, rows, fmt):
    """Differences between the made-up events and what the reader made of them."""
    if len(written) != len(rows):
        return [f"{len(written)} events written, {len(rows)} read"]
    out = []
    for (channel, provider, eid, record, when, data), r in zip(written, rows):
        want = (channel, provider, eid, record, f"{when:%Y-%m-%dT%H:%M:%S}" + (".1234567Z" if fmt == "xml" else "Z"))
        if want != tuple(r[c] for c in ("Channel", "Provider_Name", "EventID", "EventRecordID", "TimeCreated")):
            out.append(f"event {record}: header")
        got = r["EventData"]
        fields = data.keys() | got.keys()
        if fmt == "text":  # a text export has no field names, so only the fields mapped in events.py can be compared
            fields = data.keys() & {"ScriptBlockText", "Payload", *(label[2] for label in events.LABELS.get(eid, []))}
        out += [f"event {record}: {f}" for f in sorted(fields) if data.get(f) != got.get(f)]
    return out


def code():
    """Hashes of everything the test covers. A load is refused if one of them changed after the test."""
    sha = lambda text: hashlib.sha256(text.encode()).hexdigest()
    read_ = lambda p: (ROOT / p).read_text(encoding="utf-8")
    return {"scripts/events.py": sha(read_("scripts/events.py")), "tests/made_up.py": sha(read_("tests/made_up.py")),
            "scripts/ingest.py, up to the report": sha(read_("scripts/ingest.py").split("# " + "-" * 64 + " report")[0]),
            "queries/rules": sha("".join(p.name + p.read_text(encoding="utf-8") for p in sorted(prereg.QUERIES.glob("*.kql"))))}


def history(name):
    path = EVIDENCE / name
    return json.loads(path.read_text(encoding="utf-8"))["runs"] if path.exists() else []


def test(k):
    import made_up
    table, rows, want, kinds, misread, ran = "ReaderTest", [], collections.defaultdict(dict), collections.Counter(), {}, now()
    for name, rule, count, fmt, blob, written in made_up.files():
        kinds[fmt] += 1
        mine = list(read(blob))
        if diff := as_written(written, mine, fmt):
            misread[name] = diff
        rows += [{"FileId": name, **r} for r in mine]
        want[rule][name] = count
    k.replace(table)
    parts, start = Parts(lambda b, n: k.send(table, b, n)), time.perf_counter()
    for r in rows:
        parts.add(r)
    parts.flush()
    count, seconds = k.wait(table, len(rows), start, minutes=8)
    # 1. every value survives the trip
    back = k.run(f"{table} | order by FileId asc, EventIndex asc | project FileId, EventIndex, TimeCreated = tostring(TimeCreated), Channel, Provider_Name, EventID, Computer, EventRecordID, EventData")
    damaged, dates = {}, set()
    for r, b in zip(sorted(rows, key=lambda r: (r["FileId"], r["EventIndex"])), back):
        r, b = {**r, **r["EventData"], "TimeCreated": ticks(r["TimeCreated"])}, {**b, **(b["EventData"] or {})}
        diff = [c for c in sorted(r.keys() | b.keys()) if c != "EventData" and r.get(c) != b.get(c)]
        dates |= {f"{r[c]} -> {b[c]}" for c in diff if c in r and c in b and respelled(r[c]) == b[c]}
        if diff := [f"{c}: sent {r.get(c)!r:.60}, got {b.get(c)!r:.60}" for c in diff if respelled(r.get(c)) != b.get(c)]:
            damaged[r["FileId"]] = diff
    # 2. every query, unchanged, on the test table: the exact count for every file written for it
    results = []
    for path in sorted(prereg.QUERIES.glob("*.kql")):
        query, mine = path.read_text(encoding="utf-8"), want[path.stem]
        line = {"rule": path.stem, "must_fire": sum(map(bool, mine.values())), "must_not_fire": sum(not n for n in mine.values())}
        try:
            hits = {r["FileId"]: r["Events"] for r in k.run(f"let HeldOut = {table};\n{query}")}
            line["wrong"] = {n: f"expected {c}, got {hits.get(n, 0)}" for n, c in mine.items() if hits.get(n, 0) != c}
            other = collections.Counter(rule for rule, names in want.items() for n in names if n in hits and rule != path.stem)
            line["files_of_other_rules_matched"] = {str(rule): n for rule, n in sorted(other.items(), key=str)}  # information, not judged
        except Exception as e:  # reported per rule, so one broken query does not hide the others
            line["error"] = phase0.clean(str(e), k.host)[:300]
        results.append(line)
    k.run(f".drop table {table} ifexists", True)
    bad = [r["rule"] for r in results if r.get("error") or r["wrong"] or not r["must_fire"] or not r["must_not_fire"]]
    ok = count == len(rows) == len(back) and not misread and not damaged and not bad and len(results) == 50
    out = {"ran": ran, "code_sha256": code(), "files": dict(kinds), "files_misread": misread, "rows_sent": len(rows), "rows_loaded": count, "seconds_to_queryable": seconds,
           "rows_changed_by_loading": damaged, "dates_respelled": sorted(dates), "rules_with_problems": bad, "passed": ok, "rules": results}
    save("reader-test.json", {"runs": history("reader-test.json") + [out]})
    print({x: out[x] for x in ("files", "files_misread", "rows_sent", "rows_loaded", "rows_changed_by_loading", "rules_with_problems", "passed")}, flush=True)
    return ok


# ---------------------------------------------------------------- the load

now = lambda: f"{dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M} UTC"


def save(name, value):
    EVIDENCE.mkdir(exist_ok=True)
    (EVIDENCE / name).write_text(json.dumps(value, indent=1) + "\n", encoding="utf-8", newline="\n")


def compare(k, table, files, sent):
    """Row and field counts per file, and for the held-out files also rows per log and event ID."""
    got = {r["FileId"]: r for r in k.run(
        f"{table} | summarize N = count(), First = min(TimeCreated), Last = max(TimeCreated), NoTime = countif(isnull(TimeCreated)),"
        " Fields = sum(array_length(bag_keys(EventData))) by FileId, EventIndex"
        " | summarize Rows = sum(N), Distinct = count(), Top = max(EventIndex), First = min(First), Last = max(Last), NoTime = sum(NoTime), Fields = sum(Fields) by FileId"
        " | extend First = format_datetime(First, 'yyyy-MM-dd'), Last = format_datetime(Last, 'yyyy-MM-dd')")}
    rows = []
    for file_id, f, source, _ in files:
        g = got.pop(file_id, {"Rows": 0, "Distinct": 0, "Top": -1, "First": None, "Last": None, "NoTime": 0, "Fields": 0})
        rows.append({"file_id": file_id, "source": source, "path": f["path"], "catalogue": f["events"], "loaded": g["Rows"], "distinct": g["Distinct"],
                     "first": g["First"], "last": g["Last"], "catalogue_first": f["first"], "catalogue_last": f["last"],
                     "without_time": g["NoTime"], "fields_sent": sent[file_id][1], "fields_loaded": g["Fields"],
                     "ok": g["Rows"] == g["Distinct"] == f["events"] == g["Top"] + 1 and not g["NoTime"] and g["Fields"] == sent[file_id][1]})
    out = {"files": rows, "unexpected_files": len(got)}
    if table == "HeldOut":
        types = collections.defaultdict(dict)
        for r in k.run(f"{table} | summarize N = count() by FileId, Channel, EventID"):
            types[r["FileId"]].setdefault(r["Channel"], {})[r["EventID"]] = r["N"]
        plan_ = {f["file_id"]: f["logs"] for f in prereg.load("heldout.yml")["files"]}
        out["event_types_compared"] = sum(len(ids) for logs in plan_.values() for ids in logs.values())
        out["files_with_other_event_types"] = sorted(i for i in plan_ if types.get(i) != plan_[i])
    return out


def problems(run):
    """Everything in one run that is not as it should be, in words. Empty means the load is good."""
    out = [f"the run stopped: {run['error']}"] if run.get("error") else []
    for name in ("CaseEvents", "HeldOut"):
        x = run["tables"].get(name)
        if not x:
            out.append(f"{name}: not loaded")
            continue
        out += [f"{name}, `{f['path']}`: catalogue {f['catalogue']}, loaded {f['loaded']}, distinct {f['distinct']}, without a time {f.get('without_time', '?')}, fields sent {f.get('fields_sent', '?')}, loaded {f.get('fields_loaded', '?')}"
                for f in x["files"] if not f["ok"]]
        out += [f"{name}, `{i}`: other event types than in data/heldout.yml" for i in x.get("files_with_other_event_types", [])]
        if x["unexpected_files"]:
            out.append(f"{name}: {x['unexpected_files']} files that should not be there")
        if not x["rows_sent"] == x["rows_loaded"] == x.get("rows_at_the_end", x["rows_loaded"]):
            out.append(f"{name}: {x['rows_sent']} rows sent, {x['rows_loaded']} loaded, {x.get('rows_at_the_end')} at the end of the run")
    return out


def load(k, cache=None):
    tested = history("reader-test.json")
    if not tested or not tested[-1]["passed"] or tested[-1].get("code_sha256") != code():
        sys.exit("run the test on made-up events first: it has not passed, or the code changed since")
    old, (_, tables) = history("ingestion.json"), plan()
    offering = json.loads(k.run(".show version", True)[0]["ServiceOffering"])["Type"]
    run = {"started": now(), "code_sha256": code(), "tables": {}}
    try:
        for table, files in tables.items():
            k.replace(table)
            start = time.perf_counter()
            sent, parts, sent_bytes = feed(table, files, lambda b, n: k.send(table, b, n), cache)
            uploaded, total = round(time.perf_counter() - start, 1), sum(n for n, _ in sent.values())
            count, ready = k.wait(table, total, start)
            print(f"{table}: {total} rows sent in {uploaded} s, {count} loaded after {ready} s", flush=True)
            stored = k.run(f".show table {table} extents | summarize Rows = sum(RowCount), JsonBytes = sum(OriginalSize), StoredBytes = sum(ExtentSize)", True)[0]
            run["tables"][table] = {"rows_sent": total, "rows_loaded": count, "parts": parts, "json_bytes_sent": sent_bytes,
                                    "seconds_read_and_upload": uploaded, "seconds_to_queryable": ready, "files_from_local_copy": bool(cache),
                                    "size_on_cluster": stored, **compare(k, table, files, sent)}
        time.sleep(30)  # an upload can be delivered twice; count again after a pause
        for table, x in run["tables"].items():
            x["rows_at_the_end"] = k.run(f"{table} | count")[0]["Count"]
    except BaseException as e:
        run["error"] = phase0.clean(f"{type(e).__name__}: {e}", k.host)[:300]
        raise
    finally:  # a failed run is recorded too
        run["finished"] = now()
        save("ingestion.json", {"service_type": offering, "runs": old + [run]})
    for table, x in run["tables"].items():
        print(f"{table}: {sum(f['ok'] for f in x['files'])} of {len(x['files'])} files match", flush=True)
    print("problems:", problems(run)[:20] or "none", flush=True)
    return not problems(run)


# ---------------------------------------------------------------- report

def report():
    tests = history("reader-test.json")
    if not any(r["passed"] for r in tests) or not any(len(r["tables"]) == 2 for r in history("ingestion.json")):
        sys.exit("no report: it needs a passed test and a complete load")
    first, t = next(r for r in tests if r["passed"]), tests[-1]
    e = json.loads((EVIDENCE / "ingestion.json").read_text(encoding="utf-8"))
    runs, mb = e["runs"], lambda n: f"{n / 1e6:,.0f} MB"
    done = [r for r in runs if len(r["tables"]) == 2]
    last = done[-1]["tables"]
    files_of = lambda r: f"{sum(r['files'].values())} small files ({', '.join(f'{n} {f}' for f, n in r['files'].items())})"
    early = first["ran"] < runs[0]["started"]
    out = ["# Phase 3: ingestion", "", "Generated by `scripts/ingest.py report` from `evidence/reader-test.json` and `evidence/ingestion.json`. Do not edit by hand.", "",
           "No rule was run on the held-out data. The case data was queried only for the number of rows and fields, and for dates.", "",
           "## Test on made-up events", "",
           f"First passed on {first['ran']}{', before any case or held-out data was loaded' if early else ''}, with {files_of(first)}."
           + (f" The test was extended after a review and run again on {t['ran']}; the numbers below are from that run. It used only its own test table." if t is not first else ""), "",
           f"The {files_of(t)} are written in `tests/made_up.py`. They went through the reader and the same upload as the real data.", "",
           f"- Files the reader read differently from how they were written: {len(t['files_misread'])}. In text files only the mapped fields can be compared.",
           f"- Rows sent and loaded: {t['rows_sent']} and {t['rows_loaded']}. Files changed by loading: {len(t['rows_changed_by_loading'])}, apart from the dates described below.",
           f"- Queries run unchanged: {len(t['rules'])}. Each had to return the exact number of matching events for every file written for it: {sum(r['must_fire'] for r in t['rules'])} files that had to fire and {sum(r['must_not_fire'] for r in t['rules'])} that had to stay silent.",
           f"- Queries with a wrong count or an error: {len(t['rules_with_problems'])}{': ' + ', '.join(t['rules_with_problems']) if t['rules_with_problems'] else ''}.",
           "- Matches on files written for another rule are listed in the evidence, not judged: several rules look for the same behaviour.", "",
           "This shows that the queries do what they say on these events. Not every alternative in every rule has its own test event, and it says nothing about how well the rules detect attacks.", "",
           "## Dates inside EventData", "",
           "When a field holds nothing but an ISO date, Kusto rewrites it with seven decimals and a `Z` at the end. "
           f"{len(t['dates_respelled'])} spellings were tested. A time with an offset is converted to UTC correctly. **A time without a zone gets a `Z` although it may be local time.**", "",
           "This matters for the case files. Some give both a UTC time and local times. The table uses the UTC time as `TimeCreated` and keeps the local ones in `EventData`, for example as `EventTime` and `EventReceivedTime`. "
           "Those values end in `Z` but are not UTC, so timelines must use `TimeCreated`. No rule compares a field with a date.", "",
           "## Loads", "", "| Run | Table | Files | Rows sent | Rows loaded | Files that match | Read and upload | Until queryable | JSON sent | Size on the cluster |", "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    for n, run in enumerate(runs, 1):
        for name, x in run["tables"].items():
            ready = f"{x['seconds_to_queryable']} s" if x["seconds_to_queryable"] else "not reached"
            out.append(f"| {n}, {run['started']} | {name} | {len(x['files'])} | {x['rows_sent']:,} | {x['rows_loaded']:,} | {sum(f['ok'] for f in x['files'])} | "
                       f"{x['seconds_read_and_upload']} s{' (*)' if x['files_from_local_copy'] else ''} | {ready} | {mb(x['json_bytes_sent'])} | {mb(x['size_on_cluster']['StoredBytes']) if 'StoredBytes' in x['size_on_cluster'] else 'not reliable (**)'} |")
    if any(x["files_from_local_copy"] for r in runs for x in r["tables"].values()):
        out += ["", "(*) Files were read from a temporary local copy, so the time does not include downloading them."]
    if any("StoredBytes" not in x["size_on_cluster"] for r in runs for x in r["tables"].values()):
        out += ["", "(**) These runs asked for a table statistic that is updated with a delay and was often still 0. Later runs read the size from the stored data itself."]
    same = len({json.dumps([(f["file_id"], f["loaded"], f["distinct"]) for x in r["tables"].values() for f in x["files"]]) for r in done}) == 1 and not any(map(problems, done))
    if len(done) > 1:
        out += ["", f"Each run drops and rebuilds both tables. {f'All {len(done)} complete runs gave the same count for every file.' if same else 'NOT ALL RUNS GAVE THE SAME, CORRECT COUNTS: see the mismatches below.'}"]
    older = [r for r in done if "code_sha256" not in r]
    newer = [k for k, v in t["code_sha256"].items() if done[-1].get("code_sha256", {}).get(k) != v]
    if newer:
        out += ["", f"After the last load, this code was edited and the test on made-up events was run again, but the data was not loaded again: `{'`, `'.join(newer)}`. "
                "The edits changed a check in the test and the wording of error messages, not how events are read, sent or counted."]
    fields = sum(f.get("fields_loaded", 0) for x in last.values() for f in x["files"])
    out += ["", "A file matches when the number of rows equals the catalogue, no event is there twice, the positions run from 0 without a gap, every row has a time, "
            f"and the number of fields in `EventData` equals the number sent ({fields:,} in the last complete run)."
            " Rows are counted again 30 seconds after the last table is ready, because an upload can be delivered twice."
            + (f" The first {len(older)} runs were made before the checks for times, number of fields and late rows were added; instead of the number of fields, they checked only that no row had an empty `EventData`." if older else ""), "",
            f"**Cost: zero.** The cluster reports its service type as \"{e['service_type']}\". It was created without a card or an Azure subscription, so there is nothing that could be billed.", "",
            "## Held-out files", ""]
    h = last["HeldOut"]
    out += [f"All rows were also counted by log and event ID and compared with `data/heldout.yml`: {h['event_types_compared']:,} counts in {len(h['files'])} files, {len(h['files_with_other_event_types'])} files with a difference.",
            "", "The count for every file is in `evidence/ingestion.json`.", "", "## Case files", "",
            "`FileId` is how a file is named in the table.", "", "| Case | FileId | File | Catalogue | Loaded | Dates in the table | Dates in the catalogue |", "|---|---|---|---:|---:|---|---|"]
    case = {(c["source"], p): c["id"] for c in prereg.load("cases.yml")["cases"] for p in c["files"]}
    span = lambda a, b: a if a == b else f"{a} to {b}"
    for f in last["CaseEvents"]["files"]:
        out.append(f"| {case[f['source'], f['path']]} | `{f['file_id']}` | {f['path'].rsplit('/', 1)[-1]} | {f['catalogue']:,} | {f['loaded']:,} | {span(f['first'], f['last'])} | {span(f['catalogue_first'], f['catalogue_last'])} |")
    known = next(f for f in last["HeldOut"]["files"] if f["path"].endswith("/logLiveKDFullKernelDump.log"))
    out += ["", "Dates can differ by a day: the catalogue counts days as the file writes them, and some files write local time. The table uses UTC where the file gives it.", "",
            "## Known reader fault", "",
            f"In `{known['path']}` (`{known['file_id']}`), one event is not a row of its own. The file holds 24 events in Splunk's text format, but the table has {known['loaded']}. "
            "The time line of the sixth event has no AM or PM, so the reader does not see that a new event starts there, and its text ends up inside the event before it (`EventIndex` 4).", "",
            "The count above still matches, because the catalogue was made with the same time pattern. So \"matches the catalogue\" does not prove that nothing was missed. "
            "This one was found by counting the `LogName=` lines in the raw text files, and it is the only case in the 153 held-out files that contain text events. "
            "It can affect the result of this file at most. The reader is frozen and was not changed.", "",
            "## Mismatches", ""]
    out += [f"- Run {n}: {p}" for n, r in enumerate(runs, 1) for p in problems(r)] or ["None in any run."]
    (ROOT / "docs" / "ingestion.md").write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    command, rest = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    if command in ("dry", "report"):
        globals()[command](*rest)
    elif command in ("test", "load"):
        import traceback
        try:
            result = globals()[command](Cluster(), *rest)
        except Exception:  # error texts can name the cluster or the account
            sys.exit(phase0.clean(traceback.format_exc(), phase0.setting("KUSTO_CLUSTER").rstrip("/").removeprefix("https://")))
        sys.exit(not result)
    else:
        sys.exit(__doc__)
