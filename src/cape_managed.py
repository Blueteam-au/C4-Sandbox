"""Supervise one CAPEv2 task and a matching local Linux desktop inside a disposable worker."""

import asyncio
from contextlib import asynccontextmanager, suppress
from dataclasses import replace
from hashlib import sha256
from ipaddress import IPv4Network
import json
import os
from pathlib import Path
import shutil
import signal

import aiohttp

import cape_windows
from cape_report import ReportError, load_report
from catalog import Settings, SETTING_KEYS
from environments import CAPE, CONFIG, LIMITS, PROFILES, cape_task_fields
from worker import command

ROOT = Path("/opt/CAPEv2")
WORK = Path("/work")


def vm_command(entry, task_id=1):
    settings = entry["settings"]
    profile = replace(PROFILES[entry["profile"]], network=settings["network"])
    hardware = Settings(**{key: settings[key] for key in SETTING_KEYS})
    return command(WORK, WORK / "ramdisk", profile, hardware,
                   control=IPv4Network(CAPE["managed"]["control_cidr"]),
                   capture=WORK / "storage" / "analyses" / str(task_id) / "dump.pcap")


def task_options(name, entry, verifier):
    return dict(file_path=str(WORK / "input" / name), user_id=1, **cape_task_fields(entry, verifier))


def prepare(name, sample, entry, verifier):
    settings = entry["settings"]
    profile = PROFILES[entry["profile"]]
    managed = CAPE["managed"]
    link = IPv4Network(managed["control_cidr"])
    machine = entry["machine"]
    platform = entry["platform"]
    # Fail closed if this worker already contains a previous job.
    for directory in ("input", "conf", "log", "sockets", "storage/analyses", "storage/binaries"):
        (WORK / directory).mkdir(parents=True)
    (WORK / "input" / name).write_bytes(sample)
    (WORK / "submission.json").write_text(json.dumps(task_options(name, entry, verifier)))
    (WORK / "conf/cuckoo.conf").write_text(f"""[cuckoo]
machinery = c4
rooter =
# With -m 1, wait for the analysis thread after the scheduler accepts the task.
ignore_signals = no
max_machines_count = 1
max_vmstartup_count = 1
freespace = 0
freespace_processing = 0
delete_original = no
delete_bin_copy = no
memory_dump = no

[resultserver]
ip = {link[1]}
port = {managed['result_port']}
c4_live_strace = yes

[processing]
resolve_dns = no
reverse_dns = no
sort_pcap = no

[database]
connection = sqlite:////work/cape.db

[timeouts]
default = {settings['duration']}
critical = {profile.boot_timeout}
vm_state = {profile.boot_timeout}
guest_upload = {profile.boot_timeout}
""")
    (WORK / "conf/c4.conf").write_text(f"""[c4]
machines = {machine}
interface = c4ctl

[{machine}]
label = {machine}
platform = {platform}
arch = x64
ip = {link[2]}
interface = c4ctl
""")
    if platform == "windows":
        desktop = dict(cape_windows.prepare_job(name, sample, entry, verifier, work=WORK),
                       platform="windows")
    else:
        desktop = dict(display=str(WORK / "display"), ip=str(link[2]),
                       capture_ip=str(IPv4Network(CONFIG["linux"]["guest_cidr"])[15]),
                       http_ports=[port for port in CONFIG["web"]["tcp_ports"] if port == 80])
    bridge = dict(owner_id=1, socket_dir=str(WORK / "sockets"), poll_ms=managed["poll_ms"],
                  max_events=LIMITS["events"], machines={machine: desktop})
    (WORK / "bridge.json").write_text(json.dumps(bridge))
    if platform == "windows":
        return
    # Only the agent is added to the initramfs. CAPEv2 transfers the actual file
    # to this guest after boot, keeping submission, preview and report on one task.
    with (WORK / "ramdisk").open("wb") as output:
        with Path("/app/boot", profile.image, "guest.gz").open("rb") as base:
            shutil.copyfileobj(base, output)
        output.write(b"\0" * (-output.tell() % 4))
        with Path("/opt/agent.cpio").open("rb") as agent:
            shutil.copyfileobj(agent, output)


@asynccontextmanager
async def cape_process(stage, *arguments):
    # Never stream CAPE logs (which can contain sample content) to Docker or a client.
    with (WORK / f"{stage}.log").open("wb") as log:
        process = await asyncio.create_subprocess_exec(
            ROOT / ".venv/bin/python", "-u", *arguments, cwd=ROOT, start_new_session=True,
            env=os.environ | {"CAPE_CD": str(WORK / "conf"), "PYTHONPATH": str(ROOT)},
            stdin=asyncio.subprocess.DEVNULL, stdout=log, stderr=asyncio.subprocess.STDOUT)
        try:
            yield process
            if await process.wait() != 0:
                raise ReportError(f"Managed CAPEv2 failed during {stage}.")
        finally:
            if process.returncode is None:
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGTERM)
                with suppress(TimeoutError):
                    await asyncio.wait_for(process.wait(), 3)
            # Catch children that survived the parent, including QEMU and the live bridge.
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            await process.wait()



def save_diagnostics(task):
    """Temporary live-test diagnostics copied outside /work before cleanup."""
    root = Path("/diagnostics")
    try:
        root.mkdir(parents=True, exist_ok=True)
    except OSError:
        return
    files = [WORK / name for name in ("analysis.log", "submission.log", "guest verification.log", "reporting.log")]
    if isinstance(task, int):
        taskdir = WORK / "storage" / "analyses" / str(task)
        files.extend(taskdir / name for name in ("analysis.log", "files.json"))
        logs = taskdir / "logs"
        if logs.is_dir():
            files.extend(logs.iterdir())
    logdir = WORK / "log"
    if logdir.is_dir():
        files.extend(logdir.iterdir())
    written = []
    for path in files:
        try:
            if path.is_file() and path.stat().st_size:
                data = path.read_bytes()[-200_000:]
                target = root / (path.parent.name + "__" + path.name)
                target.write_bytes(data)
                written.append(f"{target.name} ({path.stat().st_size})")
        except OSError:
            pass
    (root / "files.txt").write_text("\n".join(written) + "\n")

async def analyse_managed(name, sample, entry, progress, live):
    platform = entry["platform"]
    swtpm = None
    try:
        prepare(name, sample, entry, live.verifier)
        async with cape_process("submission", "c4_submit.py"):
            pass
        task = int((WORK / "task").read_text())
        if not 0 < task <= 0xffffffff:
            raise ReportError("Invalid managed CAPEv2 task number.")
        await progress(task, "pending")
        digest = sha256(sample).hexdigest()
        if platform == "windows":
            windows = CAPE["managed"]["windows"]
            image = windows["images"][windows["profiles"][entry["profile"]]["image"]]
            if image.get("tpm"):
                swtpm = cape_windows.start_swtpm(WORK / "windows-guest")
        else:
            (WORK / "vm.json").write_text(json.dumps(vm_command(entry, task)))
        socket = WORK / "sockets" / f"task-{task}" / "stream.sock"
        display = cape_windows.display_path(WORK) if platform == "windows" else WORK / "display"
        try:
            async with cape_process("analysis", "cuckoo.py", "-m", "1") as scheduler:
                while scheduler.returncode is None and not display.is_socket():
                    await asyncio.sleep(0.1)
                await progress(task, "running")
                for _ in range(50):
                    if socket.is_socket() or scheduler.returncode is not None:
                        break
                    await asyncio.sleep(0.1)
                async with aiohttp.ClientSession(connector=aiohttp.UnixConnector(path=str(socket))) as client:
                    try:
                        live.start(client, "http://cape/apiv2", task, entry["machine"], digest)
                        await scheduler.wait()
                    finally:
                        await live.stop()
            await progress(task, "completed")
            async with cape_process("guest verification", "c4_submit.py", str(task)):
                pass
            async with cape_process("reporting", "utils/process.py", "-r", str(task)):
                pass
            await progress(task, "reported")
            path = WORK / "storage" / "analyses" / str(task) / "reports" / "report.json"
            limit = CAPE["report_mib"] << 20
            if not path.is_file() or path.stat().st_size > limit:
                raise ReportError("Managed CAPEv2 report is missing or exceeds the configured size limit.")
            return load_report(path.read_bytes(), max_bytes=limit, max_events=LIMITS["events"],
                               task_id=task, sha256=digest)
        finally:
            if swtpm is not None:
                cape_windows.stop_swtpm(swtpm)
    finally:
        if platform == "windows":
            save_diagnostics(locals().get("task"))
            cape_windows.cleanup_work()
