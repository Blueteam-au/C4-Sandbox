"""In-memory FIFO. One event loop owns all job state. Times are monotonic."""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
import secrets

from environments import CAPE, CAPE_MODES, DEFAULT_PROFILE, LIMITS, MAX_FILE, PROFILES, REVISION, cape_environment, resolve

MAX_PENDING_BYTES = LIMITS["pending_mib"] * 1024 * 1024
MAX_PENDING = LIMITS["queued_jobs"]
MAX_EVENTS = LIMITS["events"]
TTL = LIMITS["retention"]
TRACE = re.compile(r"^(\d+)\s+(?:<\.\.\. )?([a-z0-9]+)(?:\(| resumed>)")
CHILD = re.compile(r" = ([1-9][0-9]{0,8})$")
LOAD = re.compile(r"C4_LOAD ([0-9]{1,3}) ([0-9]{1,3})")
WINDOWS_EVENTS = {4688: ("process", "Process start"), 4663: ("file", "File access"),
                  5156: ("network", "Allowed connection"), 5157: ("network", "Blocked connection")}
CAPTURE = re.compile(r"[0-9a-f]{16}-[0-9]{1,10}-[0-9a-f]{16}\.pcap")


def windows_event(line, ms):
    if not line.startswith("C4_EVENT "):
        return None
    try:
        data = json.loads(line[9:])
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    pid, code, target = data.get("pid"), data.get("id"), data.get("target")
    if (type(pid) is not int or not 0 < pid <= 0xffffffff or type(code) is not int or code not in WINDOWS_EVENTS
            or not isinstance(target, str) or not 0 < len(target) <= 384 or not target.isprintable()):
        return None
    kind, call = WINDOWS_EVENTS[code]
    event = dict(ms=ms, pid=pid, kind=kind, call=call, target=target, event_id=code,
                 detail=f"Windows Security {code} · {call} · {target}")
    if code == 4688:
        parent = data.get("parent")
        if type(parent) is not int or not 0 <= parent <= 0xffffffff or pid == parent:
            return None
        event["parent"] = parent
    if code == 4663:
        mask = data.get("mask")
        if not isinstance(mask, str) or not re.fullmatch(r"0x[0-9a-fA-F]{1,8}", mask):
            return None
        event["mask"] = mask
        event["detail"] += " · Access mask " + mask
    return event


class Rejected(ValueError):
    def __init__(self, status, message):
        self.status = status
        super().__init__(message)


def classify(call, detail):
    if call in {"execve", "execveat", "clone", "clone3", "fork", "vfork"}:
        return "process"
    if call in {"connect", "bind", "sendto"}:
        if "AF_INET" in detail:
            return "network"
    elif call in {"open", "openat", "openat2"}:
        if any(flag in detail for flag in ("O_CREAT", "O_WRONLY", "O_RDWR", "O_TRUNC")):
            return "file"
    elif call in {"creat", "rename", "renameat", "renameat2", "unlink", "unlinkat",
                  "mkdir", "mkdirat", "rmdir", "chmod"}:
        return "file"
    return None


class Job:
    def __init__(self, owner, name, mode, sample, now, profile, settings):
        self.id = secrets.token_hex(16)
        self.owner = owner
        self.name = name
        self.mode = mode
        self.profile = profile
        self.settings = settings
        self.sample = sample
        self.size = len(sample)
        self.digest = sha256(sample).hexdigest()
        self.created = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.status = "queued"
        self.deadline = now + LIMITS["queue_timeout"]
        self.started = None
        self.ended = None
        self.events = []
        self.truncated = False
        self.resources = None
        self.last_meter = None
        self.gap = False
        self.unfinished = {}

    def ready(self, now):
        self.started = now
        self.status = "running"
        self.deadline = now + self.settings.duration

    def finish(self, status, now):
        if self.ended is None:
            self.sample = b""
            self.ended = now
            self.status = status

    def remaining(self, now):
        return 0 if self.ended is not None else max(0, round(self.deadline - now))

    def observe(self, line, now):
        if self.started is None or self.ended is not None:
            return
        if line.startswith("C4_LOAD"):
            match = LOAD.fullmatch(line)
            if match and max(map(int, match.groups())) <= 100:
                self.gap |= now - (self.last_meter if self.last_meter is not None else self.started) > 10
                self.last_meter = now
                self.resources = dict(cpu=int(match[1]), ram=int(match[2]))
            return
        ms = int((now - self.started) * 1000)
        if self.profile.pool == "windows":
            event = windows_event(line, ms)
            if not event:
                self.gap = True
            elif len(self.events) >= MAX_EVENTS:
                self.truncated = True
            else:
                self.events.append(event)
            return
        if len(self.events) >= MAX_EVENTS:
            self.truncated = True
            return
        match = TRACE.match(line)
        if not match or len(match[1]) > 9:
            return
        pid, call = match.groups()
        if line.endswith("<unfinished ...>"):
            if len(self.unfinished) < 64:
                self.unfinished[pid] = (call, line.removesuffix("<unfinished ...>").rstrip())
            else:
                self.gap = True
            return
        if "resumed>" in match[0] and pid in self.unfinished:
            previous, prefix = self.unfinished.pop(pid)
            if previous == call:
                line = prefix + line[match.end():]
                match = TRACE.match(line)
        kind = classify(call, line)
        if kind:
            event = dict(ms=ms, pid=int(pid),
                         kind=kind, call=call, detail=line[match.start(2):][:512])
            if call in {"fork", "vfork", "clone", "clone3"} and (child := CHILD.search(line)):
                event["child"] = int(child[1])
            self.events.append(event)

    def summary(self, now):
        stop = now if self.ended is None else self.ended
        elapsed = int((stop - self.started) * 1000) if self.started is not None else 0
        stale = self.started is not None and stop - (self.last_meter if self.last_meter is not None else self.started) > 10
        telemetry = dict(source="strace" if self.profile.pool == "linux" else "Windows Security",
                         activity=bool(self.events), resource_samples=self.last_meter is not None,
                         gap=self.gap or stale or (self.status == "failed" and self.started is not None),
                         unfinished=len(self.unfinished))
        return dict(id=self.id, name=self.name, mode=self.mode, size=self.size, sha256=self.digest,
                    profile=self.profile.id, label=self.profile.label, settings=asdict(self.settings),
                    image=self.profile.image, config_revision=REVISION,
                    pool=self.profile.pool, network=self.profile.network, path=self.profile.path,
                    connectivity=self.profile.connectivity, coverage=self.profile.coverage, telemetry=telemetry,
                    created=self.created, status=self.status, remaining=self.remaining(now),
                    elapsed_ms=elapsed, count=len(self.events), truncated=self.truncated, resources=self.resources)


@dataclass(frozen=True)
class CapeProfile:
    id: str | None
    label: str
    boot_timeout: int
    live: bool = False
    pool: str = "cape"


LIVE_GROUPS = {"process": {"start", "exit", "fork"}, "file": {"api", "read", "write", "remove", "artifact"},
               "network": {"connect", "tcp", "dns", "http"}}


def live_event(row):
    """Keep the preview small. Neither raw trace lines nor guest buffers cross this API."""
    if not isinstance(row, dict) or set(row) - {"kind", "group", "call", "target", "pid", "parent", "child", "ms", "http_status"}:
        return None
    for key, size in (("kind", 10), ("group", 12), ("call", 32), ("target", 320)):
        value = row.get(key)
        if not isinstance(value, str) or not 0 < len(value) <= size or not value.isprintable():
            return None
    if row["group"] not in LIVE_GROUPS.get(row["kind"], ()):
        return None
    if type(row.get("ms")) is not int or not 0 <= row["ms"] <= 86400000:
        return None
    for name in ("pid", "parent", "child"):
        if name in row and (type(row[name]) is not int or not 1 <= row[name] <= 0xffffffff):
            return None
    if "http_status" in row and (row["group"] != "http" or type(row["http_status"]) is not int
                                 or not 100 <= row["http_status"] <= 599):
        return None
    return {"pid": None, **row, "detail": row["call"] + " · " + row["target"]}


class CapeJob(Job):
    """A report or an optionally interactive, task-bound remote submission."""

    def __init__(self, owner, name, mode, sample, now, profile, settings):
        super().__init__(owner, name, mode, sample, now, profile, settings)
        self.cape = {"phase": "queued", "task_id": None}
        if mode == "cape-submit" and "managed" in CAPE:
            self.cape.update(managed=True, revision=CAPE["managed"]["revision"])
        self.live_start = None
        if profile.live and mode == "cape-submit":
            self.cape.update(live="waiting", preview_artifacts=0)
        self.findings = None
        self.capture = None
        if mode == "cape-import":
            # Never display the report file's hash or length as those of the analysed sample.
            self.digest = self.size = None

    @property
    def desktop(self):
        return (self.ended is None and self.status == "running" and self.cape["phase"] == "running"
                and self.cape.get("live") == "connected")

    def finish(self, status, now):
        super().finish(status, now)
        if self.profile.live:
            self.cape["live"] = "ended"

    def preview(self, data, now):
        if (not self.profile.live or self.mode != "cape-submit" or self.cape["phase"] != "running"
                or type(data.get("task_id")) is not int or data["task_id"] != self.cape["task_id"]):
            self.gap = True
            return
        state = data.get("live")
        if state in ("connected", "unavailable", "ended"):
            if self.cape["live"] == "ended":
                return
            self.cape["live"] = state
            if state == "connected" and self.live_start is None:
                self.live_start = now
            if state == "unavailable":
                self.gap = True
            return
        batch = data.get("events")
        if not self.desktop or not isinstance(batch, list) or len(batch) > 128:
            self.gap = True
            return
        self.gap |= bool(data.get("gap"))
        for row in batch:
            if len(self.events) >= MAX_EVENTS:
                self.truncated = True
                break
            event = live_event(row)
            if event:
                if event["group"] == "artifact":
                    self.cape["preview_artifacts"] += 1
                self.events.append(event)
            else:
                self.gap = True

    def managed_profile(self):
        if self.mode != "cape-submit" or not self.cape.get("managed"):
            return None
        profile_ids = [
            entry.get("profile") for entry in CAPE.get("environments", ())
            if isinstance(entry, dict) and entry.get("id") == self.profile.id
        ]
        profile_ids.append(self.profile.id)
        for profile_id in profile_ids:
            try:
                profile = PROFILES[profile_id]
            except (KeyError, TypeError):
                continue
            if (getattr(profile, "pool", None) == "windows-cape"
                    and isinstance(getattr(profile, "boot_timeout", None), (int, float))
                    and not isinstance(profile.boot_timeout, bool) and profile.boot_timeout > 0):
                return profile
        return None

    def accept(self, data, now):
        if self.ended is not None:
            return
        if self.started is None:
            self.started = now
        if "error" in data:
            self.cape["error"] = str(data["error"])[:192]
            self.finish("failed", now)
            return
        if "live" in data or "events" in data:
            self.preview(data, now)
            return
        if "report" not in data:
            phase, task = data.get("phase"), data.get("task_id")
            if phase == "preparing":
                profile = self.managed_profile()
                if (profile is None or self.cape["task_id"] is not None
                        or data.get("task_id") is not None):
                    self.finish("failed", now)
                    return
                self.status = "running"
                self.cape["phase"] = "preparing"
                self.deadline = now + CAPE["deadline_seconds"] + profile.boot_timeout
                return
            if (self.mode != "cape-submit" or type(task) is not int or not 0 < task <= 0xffffffff
                    or self.cape["task_id"] not in (None, task)
                    or phase not in ("pending", "running", "distributed", "completed",
                                     "distributed_completed", "reported")):
                self.finish("failed", now)
                return
            first = self.cape["task_id"] is None
            self.status = "running"
            self.cape.update(phase=phase, task_id=task)
            if first:
                self.deadline = now + CAPE["deadline_seconds"]
            if self.profile.live and phase in ("completed", "distributed_completed", "reported"):
                self.cape["live"] = "ended"
            return

        report = data["report"]
        if (not isinstance(report, dict) or not isinstance(report.get("events"), list)
                or len(report["events"]) > MAX_EVENTS
                or not isinstance(report.get("signatures"), list) or not isinstance(report.get("artifacts"), list)
                or not re.fullmatch(r"[0-9a-f]{64}", str(report.get("sha256")))
                or (self.mode == "cape-submit" and (report["sha256"] != self.digest
                    or report.get("task_id") != self.cape["task_id"] or not self.cape["task_id"]))):
            self.finish("failed", now)
            return
        capture = report.pop("capture", None)
        if capture is not None and (self.mode != "cape-submit" or not isinstance(capture, str)
                                    or not CAPTURE.fullmatch(capture)):
            self.finish("failed", now)
            return
        if self.mode == "cape-import":
            self.name, self.size, self.digest = report["name"], report["size"], report["sha256"]
        self.events = report.pop("events")
        self.truncated = report["truncated"]
        self.findings = report
        self.capture = capture
        self.cape.update(phase="reported", task_id=report["task_id"], duration_ms=report["duration_ms"],
                         signatures=len(report["signatures"]), artifacts=len(report["artifacts"]),
                         has_errors=report.get("has_errors", False))
        self.finish("completed", now)

    def summary(self, now):
        imported = self.mode == "cape-import"
        duration = self.cape.get("duration_ms")
        if self.live_start is not None and not self.findings:
            duration = int(((self.ended or now) - self.live_start) * 1000)
        source = "Imported CAPEv2 JSON" if imported else "Private CAPEv2 API"
        network = "report" if imported else "managed"
        connectivity = "Report only" if imported else "Private CAPEv2 server"
        if self.cape.get("managed"):
            source = "C4 managed CAPEv2"
            network = self.settings["network"]
            connectivity = "Public web and DNS" if network == "web" else "Offline"
        preview = self.profile.live and not self.findings
        if preview:
            source = "Live CAPEv2 preview"
        return dict(id=self.id, name=self.name, mode=self.mode, size=self.size, sha256=self.digest,
                    profile=self.profile.id, label=self.profile.label, settings=self.settings, pool="cape",
                    network=network, config_revision=REVISION, connectivity=connectivity,
                    coverage=("Provisional CAPEv2 activity preview" if preview else "Selected evidence from CAPEv2 report.json"),
                    cape=self.cape.copy(),
                    telemetry=dict(source=source,
                                   activity=bool(self.events), resource_samples=False,
                                   gap=self.cape.get("has_errors", False) or (self.gap and not self.findings),
                                   unfinished=0),
                    created=self.created, status=self.status, remaining=self.remaining(now),
                    elapsed_ms=duration or 0, count=len(self.events), truncated=self.truncated, resources=None,
                    pcap=bool(self.capture))


class Pool:
    def __init__(self):
        self.jobs = {}

    def find(self, owner, key):
        job = self.jobs.get(key)
        if job and job.owner == owner:
            return job
        return None

    def submit(self, owner, name, mode, sample, now, profile_id=None, *, cape_settings=None, **values):
        try:
            if mode in CAPE_MODES:
                environment = cape_environment(mode, profile_id, cape_settings)
                if values:
                    raise ValueError("CAPEv2 uses the selected server environment.")
                profile = CapeProfile(profile_id, environment["label"] if environment else "CAPEv2",
                                      CAPE["deadline_seconds"], bool(environment and environment.get("live")))
                settings = environment.get("settings") if environment else None
            else:
                if cape_settings is not None:
                    raise ValueError("CAPEv2 settings require a CAPEv2 submission.")
                profile, settings = resolve(DEFAULT_PROFILE if profile_id is None else profile_id, mode, values)
        except ValueError as error:
            raise Rejected(400, str(error)) from error
        if not 0 < len(sample) <= MAX_FILE:
            raise Rejected(400, f"Choose a nonempty file up to {LIMITS['upload_mib']} MiB and a launch mode.")
        if not re.fullmatch(r"[^/\\\x00-\x1f\x7f]{1,160}", name) or not name.isprintable():
            raise Rejected(400, "Use a printable filename up to 160 characters.")
        self.expire(now)
        active = [j for j in self.jobs.values() if j.ended is None]
        if any(j.owner == owner for j in active):
            raise Rejected(409, "Finish the current session before starting another.")
        if (sum(j.status == "queued" for j in active) >= MAX_PENDING or
                sum(len(j.sample) for j in active) + len(sample) > MAX_PENDING_BYTES):
            raise Rejected(429, "The queue is full. Try again after another session finishes.")
        job_class = CapeJob if mode in CAPE_MODES else Job
        job = job_class(owner, name, mode, sample, now, profile, settings)
        self.jobs[job.id] = job
        return job

    def claim(self, now, pool="linux"):
        self.expire(now)
        for job in self.jobs.values():
            if job.status == "queued" and job.profile.pool == pool:
                job.status = "booting"
                job.deadline = now + job.profile.boot_timeout
                return job
        return None

    def expire(self, now):
        completed = []
        for job in self.jobs.values():
            if job.ended is None and job.deadline <= now:
                job.finish("failed" if job.status == "booting" else "expired", now)
            if job.ended is not None:
                completed.append(job)
        # A short-lived report store, bounded even during a burst of cancellations.
        for index, job in enumerate(sorted(completed, key=lambda item: item.ended)):
            if now - job.ended >= TTL or index < len(completed) - LIMITS["retained_reports"]:
                del self.jobs[job.id]
