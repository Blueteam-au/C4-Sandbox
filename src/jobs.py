"""In-memory FIFO. One event loop owns all job state. Times are monotonic."""

from dataclasses import asdict
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
import secrets

from environments import DEFAULT_PROFILE, LIMITS, MAX_FILE, REVISION, resolve

MAX_PENDING_BYTES = LIMITS["pending_mib"] * 1024 * 1024
MAX_PENDING = LIMITS["queued_jobs"]
MAX_EVENTS = LIMITS["events"]
TTL = LIMITS["retention"]
TRACE = re.compile(r"^(\d+)\s+(?:<\.\.\. )?([a-z0-9]+)(?:\(| resumed>)")
CHILD = re.compile(r" = ([1-9][0-9]{0,8})$")
LOAD = re.compile(r"C4_LOAD ([0-9]{1,3}) ([0-9]{1,3})")
WINDOWS_EVENTS = {4688: ("process", "Process start"), 4663: ("file", "File access"),
                  5156: ("network", "Allowed connection"), 5157: ("network", "Blocked connection")}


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


class Pool:
    def __init__(self):
        self.jobs = {}

    def find(self, owner, key):
        job = self.jobs.get(key)
        if job and job.owner == owner:
            return job
        return None

    def submit(self, owner, name, mode, sample, now, profile_id=DEFAULT_PROFILE, **values):
        try:
            profile, settings = resolve(profile_id, mode, values)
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
        job = Job(owner, name, mode, sample, now, profile, settings)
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
