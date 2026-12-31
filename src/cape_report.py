"""Bounded, display-only projection of a CAPEv2 file report. Never load referenced files or URLs."""

from datetime import datetime, timezone
import json
import re
from urllib.parse import urlsplit

from catalog import unique_fields


class ReportError(ValueError):
    """A safe message that never includes report content."""


def obj(value):
    return value if isinstance(value, dict) else {}


def items(value):
    return value if isinstance(value, list) else []


def clean(value, limit=192):
    if not isinstance(value, str):
        return ""
    # Keep filenames and display text single-line. Drop control and direction overrides.
    return "".join(c if c.isprintable() else " " for c in value[:limit]).strip()


def integer(value, maximum=0xffffffff):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,15}", value):
        value = int(value)
    return value if type(value) is int and 0 <= value <= maximum else None


def digest(value):
    if isinstance(value, str) and re.fullmatch(r"[a-fA-F0-9]{64}", value):
        return value.lower()
    return ""


def filename(value):
    return re.split(r"[/\\]", clean(value, 768))[-1][:160]


def instant(value):
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        dt = datetime.fromisoformat(value.replace(",", "."))
        return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()
    except (ValueError, OverflowError, OSError):
        return None


def http_target(record):
    """Keep host and path only, without headers, credentials, query strings or fragments."""
    try:
        url = urlsplit(clean(record.get("uri"), 512))
        host = url.hostname or urlsplit("//" + clean(record.get("host"))).hostname
        path = url.path or urlsplit(clean(record.get("path"))).path
        if host:
            return (host + ("/" if not path.startswith("/") else "") + path)[:320]
    except ValueError:
        pass
    return ""


def load_report(data, *, max_bytes, max_events, task_id=None, sha256=None):
    if not 0 < len(data) <= max_bytes:
        raise ReportError("The CAPEv2 report exceeds the configured size limit.")
    try:
        report = json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique_fields)
    except (ValueError, RecursionError, OverflowError):
        raise ReportError("Choose an uncompressed CAPEv2 report.json file.") from None
    info = obj(obj(report).get("info"))
    target = obj(obj(obj(report).get("target")).get("file"))
    number, file_hash = integer(info.get("id")), digest(target.get("sha256"))
    if not number or not file_hash or info.get("category", "file") != "file":
        raise ReportError("Expected a CAPEv2 file report with a task ID and target SHA-256.")
    if task_id is not None and (task_id != number or file_hash != sha256):
        raise ReportError("CAPEv2 returned a different task or file. The report was discarded.")

    behavior, network, cape = (obj(report.get(key)) for key in ("behavior", "network", "CAPE"))
    summary = obj(behavior.get("summary"))
    started = instant(info.get("started"))
    duration = info.get("duration")
    duration = int(duration * 1000) if type(duration) in (int, float) and 0 <= duration <= 86400 else None
    score = report.get("malscore", info.get("score"))
    if type(score) not in (int, float) or not 0 <= score <= 100:
        score = None

    result = dict(task_id=number, sha256=file_hash, name=filename(target.get("name")) or file_hash,
                  size=integer(target.get("size"), 2**53 - 1), file_type=clean(target.get("type")),
                  version=clean(info.get("version"), 60), started=clean(info.get("started"), 40),
                  duration_ms=duration, package=clean(info.get("package"), 60),
                  platform=clean(obj(info.get("machine")).get("platform"), 60), score=score,
                  has_errors=bool(obj(report.get("debug")).get("errors")),
                  signatures=[], artifacts=[], families=[], rules=[], events=[], truncated=False)
    # Keep the entire normalized frame below the broker's 1 MiB WebSocket limit.
    budget = 820_000

    def append(section, row, maximum):
        nonlocal budget
        entries = result[section]
        if len(entries) >= maximum or budget < 128:
            result["truncated"] = True
            return False
        cost = len(json.dumps(row, ensure_ascii=False).encode()) + 2
        if cost > budget:
            result["truncated"] = True
            return False
        budget -= cost
        entries.append(row)
        return True

    def event(kind, group, call, value, *, pid=None, parent=None, timestamp=None, note=""):
        value = clean(value, 320)
        if not value:
            return True
        when = instant(timestamp)
        ms = None
        if started is not None and when is not None and 0 <= when - started <= 86400:
            ms = round((when - started) * 1000)
        row = dict(kind=kind, group=group, call=call, target=value, pid=pid, ms=ms,
                   detail=clean(note, 320) or f"{call} · {value}")
        if parent and parent != pid:
            row["parent"] = parent
        return append("events", row, max_events)

    def add_name(section, value):
        name = clean(value, 96)
        if name and name not in result[section]:
            append(section, name, 48)

    for match in items(report.get("detections"))[:64]:
        add_name("families", obj(match).get("family") if isinstance(match, dict) else match)
    for config in items(cape.get("configs"))[:64]:
        # Only the family name is relevant. Extracted configuration values may contain secrets.
        for key in list(obj(config))[:8]:
            if not key.startswith("_") and key not in ("sha256", "md5", "sha1"):
                add_name("families", key)
    for key in ("yara", "cape_yara"):
        for rule in items(target.get(key))[:64]:
            add_name("rules", obj(rule).get("name"))

    for match in items(report.get("signatures")):
        signature = obj(match)
        name = clean(signature.get("name"), 96)
        description = clean(signature.get("description"), 320)
        if not (name or description):
            continue
        ttps = [v for v in items(signature.get("ttps"))[:10] if isinstance(v, str)
                and re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", v)]
        if not append("signatures", dict(name=name, description=description,
                                         severity=integer(signature.get("severity"), 10), ttps=ttps), 64):
            break
    result["signatures"].sort(key=lambda row: row["severity"] or 0, reverse=True)

    for label, files in (("Dropped file", report.get("dropped")), ("Payload", cape.get("payloads"))):
        for entry in items(files):
            artifact = obj(entry)
            name = filename(artifact.get("name")) or filename(artifact.get("path"))
            checksum = digest(artifact.get("sha256"))
            if not name and not checksum:
                continue
            record = dict(kind=label, name=name or checksum, sha256=checksum,
                          size=integer(artifact.get("size"), 2**53 - 1), type=clean(artifact.get("type")))
            if not append("artifacts", record, 96):
                break

    # CAPE can return a flat process list, a nested tree, or both.
    seen_pids = set()
    rows = []
    pending = [(item, None) for item in reversed(items(behavior.get("processes"))[:1024])]
    if not pending:
        pending = [(item, None) for item in reversed(items(behavior.get("processtree"))[:1024])]
    while pending and len(rows) < 1024:
        entry, ancestor = pending.pop()
        proc = obj(entry)
        pid = integer(proc.get("process_id", proc.get("pid")))
        if not pid or pid in seen_pids:
            continue
        seen_pids.add(pid)
        parent = integer(proc.get("parent_id", ancestor))
        image = clean(proc.get("module_path"), 320) or clean(proc.get("process_name") or proc.get("name"))
        if not event("process", "start", "Process", image or f"PID {pid}", pid=pid, parent=parent,
                     timestamp=proc.get("first_seen")):
            break
        rows.append((pid, proc))
        pending.extend((item, pid) for item in reversed(items(proc.get("children"))[:1024]))
    if pending or len(items(behavior.get("processes"))) > 1024:
        result["truncated"] = True

    for entry in items(network.get("dns")):
        query = obj(entry)
        domain = clean(query.get("request"))
        answers = [clean(obj(answer).get("data"), 96) for answer in items(query.get("answers"))[:8]]
        if not event("network", "dns", "DNS", domain, note=" · ".join(filter(None, [domain, *answers]))):
            break
    for key in ("http", "https", "http_ex", "https_ex"):
        for entry in items(network.get(key)):
            request = obj(entry)
            method = clean(request.get("method"), 12)
            call = key.split("_")[0].upper() + (" " + method if method else "")
            if not event("network", "http", call, http_target(request)):
                break
    for proto in ("tcp", "udp"):
        for entry in items(network.get(proto)):
            flow = obj(entry)
            dest = clean(flow.get("dst"), 128)
            port = integer(flow.get("dport"), 65535)
            if dest and not event("network", proto, proto.upper(), f"{dest}:{port}" if port else dest):
                break
    for entry in items(network.get("domains")):
        if not event("network", "domain", "Domain", obj(entry).get("domain") if isinstance(entry, dict) else entry):
            break

    for artifact in result["artifacts"]:
        if not event("file", "artifact", artifact["kind"], artifact["name"], note=artifact["sha256"]):
            break

    # Summary records have no reliable PID or timestamp. Never attribute them to the target process.
    files = (("read_files", "read", "Read"), ("write_files", "write", "Write"),
             ("delete_files", "remove", "Delete"))
    registry = (("read_keys", "read", "Read key"), ("write_keys", "write", "Write key"),
                ("delete_keys", "remove", "Delete key"))
    described = set()
    for pid, proc in rows:
        for key, group, call in files:
            for path in items(obj(proc.get("file_activities")).get(key)):
                value = clean(path, 320)
                if not event("file", group, call, value, pid=pid):
                    break
                described.add((key, value))
    for kind, actions, fallback, label in (("registry", registry, "keys", "Registry key"),
                                           ("file", files, "files", "File")):
        known = set()
        for key, group, call in actions:
            for path in items(summary.get(key)):
                value = clean(path, 320)
                if (key, value) not in described and not event(kind, group, call, value):
                    break
                known.add(value)
        for path in items(summary.get(fallback)):
            value = clean(path, 320)
            if value not in known and not event(kind, "observed", label, value):
                break
    for key, call in (("mutexes", "Mutex"), ("created_services", "Create service"), ("started_services", "Start service")):
        for value in items(summary.get(key)):
            if not event("system", "system", call, value):
                break

    # Use selected named fields only. Raw argument bags can contain credentials and entire buffers.
    categories = {"filesystem": ("file", ("FileName", "FilePath", "DirectoryName")),
                  "registry": ("registry", ("FullName", "KeyName", "SubKey")),
                  "network": ("network", ("HostName", "IpAddress", "Address"))}
    for pid, proc in rows:
        calls = items(proc.get("calls"))
        if len(calls) > 10000:
            result["truncated"] = True
        for entry in calls[:10000]:
            api = obj(entry)
            category = categories.get(clean(api.get("category"), 24))
            name = clean(api.get("api"), 72)
            if not category or not name:
                continue
            kind, keys = category
            args = api.get("arguments")
            if isinstance(args, list):
                args = {clean(obj(arg).get("name"), 32): obj(arg).get("value") for arg in args[:32]}
            value = next((clean(obj(args).get(key), 320) for key in keys if obj(args).get(key)), "")
            if value and not event(kind, "api", name, value, pid=pid, timestamp=api.get("timestamp")):
                break

    result["events"].sort(key=lambda row: (row["ms"] is None, row["ms"]))
    return result
