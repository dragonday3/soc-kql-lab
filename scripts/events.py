"""Turn one dataset file into flat event rows for Kusto. The schema is fixed in PREREG.md.

parse(blob) yields dicts with the keys in COLUMNS. EventData holds every other named field.
This reads the held-out files. The case archives (EVTX, zip) are opened in Phase 3 and use the same columns.
Run this file directly for the offline self-test.
"""
import collections, datetime as dt, json, re
import xml.etree.ElementTree as ET

COLUMNS = ("EventIndex", "TimeCreated", "Channel", "Provider_Name", "EventID", "Computer", "EventRecordID", "EventData")
XML_EVENT = re.compile(rb"<Event[\s>](?:(?!<Event[\s>]).)*?</Event>", re.S)
TEXT_START = re.compile(rb"^(\d\d/\d\d/\d{4} \d\d:\d\d:\d\d [AP]M)\r?\n(?=LogName=)", re.M)
BAD_XML = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def _int(v):
    try:
        return int(str(v).strip())
    except ValueError:
        return None


def _time(v):
    """One spelling for all formats. Kusto keeps 7 digits of a second, and some files have 9."""
    m = re.match(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(\.\d{1,7})?\d*(?: ?UTC|Z)?$", v or "")
    return f"{m[1]}T{m[2]}{m[3] or ''}Z" if m else None


def _xml(block):
    root = ET.fromstring(BAD_XML.sub("", block.decode("utf-8", "replace")))
    for el in root.iter():
        el.tag = el.tag.rsplit("}", 1)[-1]
    s, data = root.find("System"), {}
    for section in ("EventData", "UserData"):
        for el in root.iterfind(f"{section}//*"):
            if len(el) == 0:  # leaves only; the first value of a repeated name wins, as in the detection lab
                data.setdefault(el.get("Name") or el.tag, (el.text or "").strip())
    get = lambda tag, attr: (s.find(tag).get(attr) if s.find(tag) is not None else None)
    return {"TimeCreated": _time(get("TimeCreated", "SystemTime")), "Channel": s.findtext("Channel"), "Provider_Name": get("Provider", "Name"),
            "EventID": _int(s.findtext("EventID")), "Computer": s.findtext("Computer"), "EventRecordID": _int(s.findtext("EventRecordID")), "EventData": data}


# Text exports: message label -> the field name Windows uses in the XML form of the same event.
# (label, which occurrence, field, runs over several lines). Only event types the rules use and text files contain;
# prereg.py check compares this with the rules.
_ACCOUNT, _ACCESS = ("Account Name", 1, "SubjectUserName", 0), ("Access Mask", 1, "AccessMask", 0)
_LOGON = [("Logon Type", 1, "LogonType", 0), ("Source Network Address", 1, "IpAddress", 0)]
_GROUP = [("Security ID", 3, "TargetSid", 0), ("Group Name", 1, "TargetUserName", 0)]
_SHARE = [_ACCOUNT, ("Source Address", 1, "IpAddress", 0), ("Share Name", 1, "ShareName", 0)]
LABELS = {
    4624: _LOGON, 4625: _LOGON,
    4662: [_ACCOUNT, _ACCESS, ("Object Type", 1, "ObjectType", 0), ("Properties", 1, "Properties", 1)],
    4663: [_ACCESS, ("Object Name", 1, "ObjectName", 0), ("Process Name", 1, "ProcessName", 0)],
    4688: [("New Process Name", 1, "NewProcessName", 0), ("Creator Process Name", 1, "ParentProcessName", 0),
           ("Process Command Line", 1, "CommandLine", 1)],
    4698: [("Task Content", 1, "TaskContent", 1)], 4702: [("Task New Content", 1, "TaskContentNew", 1)],
    4719: [("Changes", 1, "AuditPolicyChanges", 1)],
    4720: [_ACCOUNT, ("Account Name", 2, "TargetUserName", 0)],
    4741: [_ACCOUNT, ("Account Name", 2, "TargetUserName", 0)], 4724: [_ACCOUNT], 4794: [_ACCOUNT],
    4728: _GROUP, 4732: _GROUP, 4756: [*_GROUP, ("Account Name", 3, "TargetUserName", 0)],
    4768: [("Account Name", 1, "TargetUserName", 0), ("Result Code", 1, "Status", 0), ("Pre-Authentication Type", 1, "PreAuthType", 0)],
    4769: [("Service Name", 1, "ServiceName", 0), ("Failure Code", 1, "Status", 0), ("Ticket Encryption Type", 1, "TicketEncryptionType", 0)],
    4771: [("Client Address", 1, "IpAddress", 0), ("Failure Code", 1, "Status", 0)],
    4776: [("Source Workstation", 1, "Workstation", 0), ("Error Code", 1, "Status", 0)],
    5140: _SHARE, 5145: [*_SHARE, ("Relative Target Name", 1, "RelativeTargetName", 0)],
    7045: [("Service Name", 1, "ServiceName", 0), ("Service File Name", 1, "ImagePath", 0)],
}
# A multi-line value stops at the text that follows it in the message template.
STOP = re.compile(r"\n\s*\n(?:Token Elevation Type indicates|Additional Information:)")
SCRIPT = re.compile(r"Creating Scriptblock text \(\d+ of \d+\):\n(.*?)(?:\n\s*ScriptBlock ID:|\Z)", re.S)


def _labels(event_id, message):
    message, out = message.replace("\r\n", "\n"), {}
    if event_id == 4104 and (m := SCRIPT.search(message)):
        out["ScriptBlockText"] = m[1].strip()
    if event_id == 4103:
        out["Payload"] = message.partition("\nContext:")[0].strip()
    for label, nth, field, long in LABELS.get(event_id, ()):
        found = list(re.finditer(rf"^[ \t]*{re.escape(label)}:[ \t]*", message, re.M))
        if len(found) >= nth:
            rest = message[found[nth - 1].end():]
            out.setdefault(field, (STOP.split(rest)[0] if long else rest.partition("\n")[0]).strip())
    return out


def _text(stamp, block):
    """Splunk's classic text export: key=value header, then the rendered message. The message is kept whole
    under EventData.Message, and the labels in LABELS are copied to named fields. Values are not translated,
    and the time has no zone: it is stored as if it were UTC."""
    head, _, message = block.partition("Message=")
    h = dict(l.split("=", 1) for l in head.splitlines() if "=" in l)
    eid = _int(h.get("EventCode"))
    return {"TimeCreated": dt.datetime.strptime(stamp, "%m/%d/%Y %I:%M:%S %p").isoformat() + "Z", "Channel": h.get("LogName"),
            "Provider_Name": h.get("SourceName"), "EventID": eid, "Computer": h.get("ComputerName"),
            "EventRecordID": _int(h.get("RecordNumber")), "EventData": {"Message": message.strip(), **_labels(eid, message)}}


def _json(e):
    pick = lambda *names: next((e[n] for n in names if e.get(n) not in (None, "")), None)
    system = {"EventTime", "Channel", "SourceName", "EventID", "Hostname", "RecordNumber"}
    return {"TimeCreated": _time(pick("@timestamp", "EventTime", "TimeCreated", "TimeGenerated", "Timestamp")), "Channel": e.get("Channel"), "Provider_Name": pick("SourceName", "ProviderName"),
            "EventID": _int(e.get("EventID")), "Computer": pick("Hostname", "Computer"), "EventRecordID": _int(e.get("RecordNumber")),
            "EventData": {k: v if isinstance(v, str) else json.dumps(v) for k, v in e.items() if k not in system and v is not None}}


def parse(blob, errors=None):
    """Yield (format, row). errors: a Counter that receives events that could not be read."""
    errors, n = errors if errors is not None else collections.Counter(), 0
    def rows():
        found = False
        for m in XML_EVENT.finditer(blob):
            found = True
            try:
                yield "xml", _xml(m[0])
            except (ET.ParseError, AttributeError):
                errors["xml"] += 1
        starts = list(TEXT_START.finditer(blob))
        for m, nxt in zip(starts, [s.start() for s in starts[1:]] + [len(blob)]):
            found = True
            yield "text", _text(m[1].decode(), blob[m.end():nxt].decode("utf-8", "replace"))
        if not found:
            for line in blob.splitlines():
                if line.strip():
                    try:
                        yield "json", _json(json.loads(line))
                    except (ValueError, AttributeError):
                        errors["json"] += 1
    for fmt, row in rows():
        yield fmt, {"EventIndex": n, **row}
        n += 1


def selftest():
    xml = (b"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='P'/><EventID>1</EventID>"
           b"<TimeCreated SystemTime='2021-03-30T01:02:03.4Z'/><EventRecordID>7</EventRecordID><Channel>C</Channel><Computer>H</Computer></System>"
           b"<EventData><Data Name='Image'>a.exe</Data><Data Name='CommandLine'>a &lt;b&gt;\nnext line</Data></EventData></Event>\n")
    fmt, r = list(parse(xml * 2))[1]
    assert fmt == "xml" and tuple(r) == COLUMNS and r["EventIndex"] == 1 and r["EventID"] == 1 and r["EventRecordID"] == 7
    assert r["EventData"] == {"Image": "a.exe", "CommandLine": "a <b>\nnext line"}
    user = xml.replace(b"EventData>", b"UserData>").replace(b"<Data Name='Image'>a.exe</Data>", b"<X><SubjectUserName>u</SubjectUserName></X>")
    assert next(parse(user))[1]["EventData"]["SubjectUserName"] == "u"
    text = b"11/03/2020 03:38:41 PM\r\nLogName=Security\r\nEventCode=4688\r\nComputerName=H\r\nRecordNumber=5\r\nMessage=A new\r\n\r\nx=1\r\n"
    got = [r for _, r in parse(text * 2)]
    assert len(got) == 2 and got[0]["EventID"] == 4688 and got[0]["TimeCreated"] == "2020-11-03T15:38:41Z" and got[0]["EventData"]["Message"].startswith("A new")
    msg = "A new process.\r\n\r\nCreator Subject:\r\n\tAccount Name:\t\tann\r\n\r\nProcess Information:\r\n\tNew Process Name:\tC:\\\\x.exe\r\n\tCreator Process Name:\t\r\n\tProcess Command Line:\tx.exe a\r\nb\r\n\r\nToken Elevation Type indicates x"
    assert _labels(4688, msg) == {"NewProcessName": "C:\\\\x.exe", "ParentProcessName": "", "CommandLine": "x.exe a\nb"}
    msg = "Subject:\n\tSecurity ID:\t\tS1\nMember:\n\tSecurity ID:\t\tS2\nGroup:\n\tSecurity ID:\t\tS3\n\tGroup Name:\t\tAdmins\n"
    assert _labels(4732, msg) == {"TargetSid": "S3", "TargetUserName": "Admins"}
    assert _labels(4104, "Creating Scriptblock text (1 of 1):\nGet-X\n\nGet-Y\n\nScriptBlock ID: 1\nPath: ") == {"ScriptBlockText": "Get-X\n\nGet-Y"}
    assert _labels(4103, "CommandInvocation(X)\nContext:\n  y") == {"Payload": "CommandInvocation(X)"}
    fmt, r = next(parse(b'{"EventTime":"2020-10-08 01:02:03","EventID":4624,"Channel":"Security","Hostname":"H","LogonType":10}\n'))
    assert fmt == "json" and r["Channel"] == "Security" and r["EventData"] == {"LogonType": "10"}
    assert r["TimeCreated"] == "2020-10-08T01:02:03Z" and _time("2024-01-02T03:04:05.123456789Z") == "2024-01-02T03:04:05.1234567Z"
    assert _time("2024-01-02 03:04:05.123456 UTC") == "2024-01-02T03:04:05.123456Z" and _time("soon") is None
    msg = "Subject:\n\tAccount Name:\t\tann\nNew Computer Account:\n\tAccount Name:\t\tPC1$\n"
    assert _labels(4741, msg) == {"SubjectUserName": "ann", "TargetUserName": "PC1$"}
    bad = collections.Counter()
    assert not list(parse(b"<Event><System></Event>", bad)) and bad["xml"] == 1
    print("events selftest ok")


if __name__ == "__main__":
    selftest()
