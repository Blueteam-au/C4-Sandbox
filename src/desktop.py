"""Single-use Windows display relay. Runs with no network device or cloud credentials."""

import asyncio
from contextlib import suppress
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory

from environments import PROFILES
from worker import forward


def commands(directory, resolution, fingerprint):
    if not any(p.pool == "windows" and resolution in p.resolution for p in PROFILES.values()):
        raise ValueError("Invalid desktop geometry.")
    if not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        raise ValueError("Invalid desktop certificate.")
    display = [
        "Xtigervnc", ":1", "-geometry", resolution, "-depth", "24", "-nolisten", "tcp",
        "-rfbport", "-1", "-rfbunixpath", str(directory / "display"), "-rfbunixmode", "0600",
        "-SecurityTypes", "None", "-AcceptCutText=0", "-SendCutText=0", "-AcceptSetDesktopSize=0",
    ]
    client = [
        "xfreerdp3", "/v:127.0.0.1:3390", "/u:C4Analyst", "/d:.", "/from-stdin:force", "/sec:nla",
        "/cert:fingerprint:sha256:" + fingerprint, "/size:" + resolution, "/f", "-clipboard",
        "/audio-mode:2", "/log-level:OFF",
    ]
    return display, client


async def relay(control, data):
    if not re.fullmatch(r"[0-9a-f]{32}", data["lease"]):
        raise ValueError("Invalid session.")
    directory = Path("/relay", data["lease"])
    display, client = commands(directory, data["resolution"], data["fingerprint"])
    password = data.pop("password")
    connected = asyncio.get_running_loop().create_future()

    def accept(reader, writer):
        if connected.done():
            writer.close()
        else:
            connected.set_result((reader, writer))

    # Only loopback exists inside this container. The provider splices the
    # first connection to the single EC2 private address for this session.
    server = await asyncio.start_server(accept, "127.0.0.1", 3390)
    processes, tasks = [], []
    try:
        x = await asyncio.create_subprocess_exec(*display, stdin=asyncio.subprocess.DEVNULL)
        processes.append(x)
        async with asyncio.timeout(15):
            while not (directory / "display").is_socket():
                if x.returncode is not None:
                    raise RuntimeError("Private display could not start.")
                await asyncio.sleep(.1)
        rdp = await asyncio.create_subprocess_exec(*client, stdin=asyncio.subprocess.PIPE,
                                                   stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        processes.append(rdp)
        rdp.stdin.write((password + "\n").encode("ascii"))
        del password
        await rdp.stdin.drain()
        rdp.stdin.close()
        peer = await asyncio.wait_for(connected, 20)
        server.close()
        tasks = [asyncio.create_task(proc.wait()) for proc in processes]
        tasks.append(asyncio.create_task(forward(control, peer)))
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        server.close()
        for task in tasks:
            task.cancel()
        for proc in processes:
            with suppress(ProcessLookupError):
                proc.kill()
        await asyncio.gather(*tasks, *(proc.wait() for proc in processes), return_exceptions=True)
        await server.wait_closed()


async def main():
    with TemporaryDirectory() as home:
        os.environ.update(DISPLAY=":1", HOME=home, XDG_RUNTIME_DIR=home)
        reader, writer = await asyncio.open_unix_connection("/relay/viewer.sock", limit=2048)
        try:
            if line := await reader.readline():
                await relay((reader, writer), json.loads(line))
        finally:
            writer.close()


if __name__ == "__main__":
    asyncio.run(main())
