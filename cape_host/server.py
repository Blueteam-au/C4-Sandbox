"""Per-task CAPE companion, reachable only through its private Unix socket."""

import asyncio
import hashlib
import hmac
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import sys
from time import monotonic

from aiohttp import web, WSMsgType

from .evidence import Evidence, WindowsEvidence


def validate(config, binding):
    """Accept only a configured machine and the matching operator's task directory."""
    number = binding["task_id"]
    owner = config["owner_id"]
    if (type(number) is not int or not 0 < number <= 0xffffffff
            or type(owner) is not int or owner < 1 or binding["owner_id"] != owner
            or not re.fullmatch(r"c4live-[0-9a-f]{64}", binding["custom"])
            or binding["machine"] not in config["machines"]
            or type(binding["timeout"]) is not int or not 1 <= binding["timeout"] <= 3600):
        raise ValueError("Unknown CAPE task or service account")
    folder = Path(binding["directory"])
    machine = config["machines"][binding["machine"]]
    if (machine.get("platform", "linux") not in ("linux", "windows")
            or not folder.is_absolute() or folder.is_symlink() or folder.name != str(number)
            or folder.parent.name != "analyses" or not folder.is_dir()
            or not Path(machine["display"]).is_absolute() or not Path(config["socket_dir"]).is_absolute()
            or type(config["poll_ms"]) is not int or not 50 <= config["poll_ms"] <= 2000
            or type(config["max_events"]) is not int or not 1 <= config["max_events"] <= 100000
            or not isinstance(machine["http_ports"], list)
            or not all(type(port) is int and 0 < port <= 65535 for port in machine["http_ports"])):
        raise ValueError("Invalid guest or task settings")
    if IPv4Address(machine["ip"]) != IPv4Address(binding["ip"]):
        raise ValueError("CAPE guest address differs from the configured machine")
    for label, other in config["machines"].items():
        if label != binding["machine"] and (
                other["ip"] == machine["ip"] or Path(other["display"]).resolve() == Path(machine["display"]).resolve()):
            raise ValueError("Each guest must have its own IP address and display")


class Display:
    """Bind each browser attach to its own VNC connection, including after a tab reload."""

    def __init__(self, socket, ws):
        self.socket = socket
        self.ws = ws
        self.tag = self.writer = self.sender = None

    async def detach(self):
        if self.writer:
            self.writer.close()
        if self.sender:
            self.sender.cancel()
            await asyncio.gather(self.sender, return_exceptions=True)
        self.tag = self.writer = self.sender = None

    async def send(self, reader, tag):
        try:
            while block := await reader.read(65536):
                async with asyncio.timeout(5):
                    await self.ws.send_bytes(tag + block)
        except (OSError, TimeoutError):
            pass
        if not self.ws.closed and tag == self.tag:
            await self.ws.send_str("closed:" + tag.hex())

    async def control(self, frame):
        if frame.type == WSMsgType.TEXT:
            if frame.data == "detach":
                await self.detach()
            elif re.fullmatch(r"attach:[0-9a-f]{16}", frame.data):
                await self.detach()
                self.tag = bytes.fromhex(frame.data[7:])
                try:
                    async with asyncio.timeout(3):
                        reader, self.writer = await asyncio.open_unix_connection(self.socket)
                except (OSError, TimeoutError):
                    await self.ws.send_str("closed:" + self.tag.hex())
                    return
                self.sender = asyncio.create_task(self.send(reader, self.tag))
        elif frame.type == WSMsgType.BINARY and self.writer and frame.data[:8] == self.tag:
            try:
                async with asyncio.timeout(3):
                    self.writer.write(frame.data[8:])
                    await self.writer.drain()
            except (OSError, TimeoutError):
                await self.ws.send_str("closed:" + self.tag.hex())
                await self.detach()


class Companion:
    def __init__(self, config, binding):
        validate(config, binding)
        self.binding = binding
        self.machine = config["machines"][binding["machine"]]
        self.directory = Path(binding["directory"])
        with (self.directory / "binary").open("rb") as binary:
            self.digest = hashlib.file_digest(binary, "sha256").hexdigest()
        self.remaining = config["max_events"]
        self.interval = config["poll_ms"] / 1000
        self.session = None
        self.started = monotonic()

    async def forward(self, ws):
        evidence = WindowsEvidence if self.machine.get("platform", "linux") == "windows" else Evidence
        source = evidence(self.directory, self.machine.get("capture_ip", self.machine["ip"]), self.machine["http_ports"])
        try:
            while True:
                rows = source.poll()
                ms = int((monotonic() - self.started) * 1000)
                overflow = len(rows) > self.remaining
                rows = rows[:self.remaining]
                self.remaining -= len(rows)
                for pos in range(0, len(rows), 64):
                    await ws.send_json({"events": [dict(row, ms=ms) for row in rows[pos:pos+64]]})
                if source.gap or overflow:
                    await ws.send_json({"events": [], "gap": True})
                    source.gap = False
                if overflow:
                    return
                # Drain bursts one bounded block at a time, yielding to desktop traffic.
                await asyncio.sleep(.01 if source.backlog else self.interval)
        except (ConnectionError, TimeoutError):
            return
        finally:
            source.close()

    async def stream(self, request):
        auth = request.headers.get("Authorization", "")
        if "Origin" in request.headers or not re.fullmatch("Bearer [a-f0-9]{64}", auth):
            raise web.HTTPForbidden()
        supplied = hashlib.sha256(auth[7:].encode("ascii")).hexdigest()
        if not hmac.compare_digest(self.binding["custom"][7:], supplied):
            raise web.HTTPForbidden()
        if self.session is not None:
            raise web.HTTPConflict()
        ws = web.WebSocketResponse(compress=False, heartbeat=10, max_msg_size=65544)
        self.session = ws
        desktop = Display(self.machine["display"], ws)
        try:
            await ws.prepare(request)
            await ws.send_json(dict(task_id=self.binding["task_id"], machine=self.binding["machine"],
                                    sha256=self.digest))
            sender = asyncio.create_task(self.forward(ws))
            try:
                async for frame in ws:
                    await desktop.control(frame)
            finally:
                sender.cancel()
                await asyncio.gather(sender, return_exceptions=True)
        finally:
            await desktop.detach()
        return ws


async def serve(config, binding):
    bridge = Companion(config, binding)
    task_id = binding["task_id"]
    directory = Path(config["socket_dir"]) / f"task-{task_id}"
    socket = directory / "stream.sock"
    app = web.Application()
    app.router.add_get(f"/apiv2/c4/live/{task_id}/", bridge.stream, allow_head=False)
    runner = web.AppRunner(app, access_log=None, shutdown_timeout=.25)
    await runner.setup()
    # Only the CAPE parent holds the write end. EOF revokes the lease before VM reuse.
    loop = asyncio.get_running_loop()
    ended = asyncio.Event()
    loop.add_reader(sys.stdin.fileno(), ended.set)
    try:
        directory.mkdir(mode=0o750)
        try:
            await web.UnixSite(runner, str(socket)).start()
            socket.chmod(0o660)
            try:
                await asyncio.wait_for(ended.wait(), binding["timeout"] + 120)
            except TimeoutError:
                pass
        finally:
            socket.unlink(missing_ok=True)
            directory.rmdir()
    finally:
        loop.remove_reader(sys.stdin.fileno())
        await runner.cleanup()


if __name__ == "__main__":
    os.umask(0o007)
    configuration = json.loads(Path(sys.argv[1]).read_bytes())
    registration = json.loads(sys.stdin.buffer.readline(4096))
    asyncio.run(serve(configuration, registration))
