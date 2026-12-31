"""One VM per worker lifetime. Only the private broker socket crosses containers."""

import asyncio
from contextlib import suppress
from ipaddress import IPv4Network
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from aiohttp import ClientSession, UnixConnector, WSMsgType

from environments import CONFIG, MAX_FILE, PROFILES, REVISION, decode_job


async def forward(left, right):
    """Connect two byte streams for a single private desktop, ending on either EOF."""
    async def copy(reader, writer):
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()

    tasks = [asyncio.create_task(copy(left[0], right[1])), asyncio.create_task(copy(right[0], left[1]))]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        for _, writer in (left, right):
            writer.close()
        await asyncio.gather(*tasks, return_exceptions=True)


def stage(directory, profile, mode, body):
    # Only the VM reads the payload. Its original name never enters a path or argv.
    if profile.pool != "linux" or mode not in profile.modes or not body:
        raise ValueError("Invalid job")
    (directory / "sample").write_bytes(body)
    (directory / "mode").write_text(mode, encoding="ascii")
    archive = directory / "ramdisk"
    with archive.open("wb") as output, Path("boot", profile.image, "guest.gz").open("rb") as base:
        shutil.copyfileobj(base, output)
        output.write(b"\0" * (-output.tell() % 4))
        output.flush()  # cpio inherits the underlying file descriptor, not the Python buffer.
        subprocess.run(["cpio", "-o", "--quiet", "-H", "newc", "--owner=1000:1000"],
                       input=b"sample\nmode\n", cwd=directory, stdout=output, check=True)
    return archive


def command(directory, archive, profile, settings, *, control=None, capture=None):
    width, height = settings.resolution.split("x")
    linux = CONFIG["linux"]
    network = ["-nic", "none"]
    params = [f"C4_DISPLAY={settings.resolution}", f"C4_HOST={linux['hostname']}",
              f"C4_LANG={linux['locale']}", f"C4_NETWORK={profile.network}"]
    if control:
        params.append(f"C4_CONTROL={control[2]}/{control.prefixlen}")
        network = ["-netdev", "tap,id=control,ifname=c4ctl,script=no,downscript=no",
                   "-device", "virtio-net-pci,netdev=control"]
    if profile.network == "web":
        lan = IPv4Network(linux["guest_cidr"])
        if control:
            network.extend(["-netdev", f"user,id=web,net={lan},ipv6=off", "-device", "virtio-net-pci,netdev=web",
                            "-object", f"filter-dump,id=pcap,netdev=web,file={capture}"])
        else:
            network = ["-nic", f"user,model=virtio-net-pci,net={lan},ipv6=off"]
        params.extend([f"C4_ADDRESS={lan[15]}/{lan.prefixlen}", f"C4_GATEWAY={lan[2]}",
                       "C4_DNS=" + ",".join(CONFIG["web"]["dns"])])
    return [
        "qemu-system-x86_64", "-no-user-config", "-nodefaults", "-no-reboot",
        "-machine", "pc,accel=kvm", "-cpu", "host", "-m", str(settings.memory_mib),
        "-smp", str(settings.vcpus),
        "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        *network, "-monitor", "none", "-serial", "null" if control else "stdio",
        "-serial", "stdio" if control else "null",
        "-device", f"VGA,xres={width},yres={height}", "-display", "none", "-vnc", f"unix:{directory}/display",
        "-kernel", f"{'/app/' if control else ''}boot/{profile.image}/kernel", "-initrd", str(archive),
        "-append", "console=ttyS1,115200 quiet panic=1 rdinit=/init " + " ".join(params),
    ]


async def trace(stream, channel):
    while line := await stream.readline():
        line = line.decode("utf-8", "replace").rstrip()
        if line == "C4_DONE":
            await channel.send_str("done")
            return
        if line == "C4_READY":
            await channel.send_str("ready")
        elif line:
            await channel.send_str("trace:" + line[:1024])


async def display(reader, channel, tag):
    try:
        while data := await reader.read(65536):
            await channel.send_bytes(tag + data)
    finally:
        if not channel.closed:
            await channel.send_str("closed:" + tag.hex())


async def controls(directory, channel):
    viewer = writer = tag = None

    async def detach():
        if viewer:
            viewer.cancel()
            writer.close()
            await asyncio.gather(viewer, return_exceptions=True)

    try:
        async for frame in channel:
            if frame.type == WSMsgType.BINARY:
                if writer and frame.data[:8] == tag:
                    writer.write(frame.data[8:])
                    await writer.drain()
            elif frame.type == WSMsgType.TEXT:
                if frame.data.startswith("attach:"):
                    await detach()
                    tag = bytes.fromhex(frame.data[7:])
                    reader, writer = await asyncio.open_unix_connection(directory / "display")
                    viewer = asyncio.create_task(display(reader, channel, tag))
                elif frame.data == "detach":
                    await detach()
                    viewer = writer = tag = None
    finally:
        await detach()


async def run(channel):
    data = await channel.receive()
    if data.type != WSMsgType.BINARY:
        return
    profile, settings, mode, body = decode_job(data.data, "linux")
    if profile.network == "web":
        require_policy()
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        archive = await asyncio.to_thread(stage, directory, profile, mode, body)
        proc = await asyncio.create_subprocess_exec(
            *command(directory, archive, profile, settings), stdin=subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE)
        tasks = [asyncio.create_task(trace(proc.stdout, channel)),
                 asyncio.create_task(controls(directory, channel))]
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED,
                                         timeout=profile.boot_timeout + settings.duration + 10)
            for task in done:
                task.result()
        finally:
            with suppress(ProcessLookupError):
                proc.kill()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            # Drain a pipe that could otherwise keep wait() blocked after kill.
            await proc.communicate()


async def main():
    for profile in PROFILES.values():
        if profile.pool == "linux":
            for file in ("kernel", "guest.gz"):
                with Path("boot", profile.image, file).open("rb") as source:
                    if not source.read(1):
                        raise RuntimeError("Guest image is empty.")
            if profile.network == "web":
                require_policy()
    async with ClientSession(connector=UnixConnector(path="/broker/worker.sock")) as client:
        async with client.ws_connect("http://broker/v1?revision=" + REVISION, heartbeat=15,
                                     max_msg_size=MAX_FILE + 1024) as channel:
            await run(channel)


def require_policy():
    expected = f"{Path('/proc/self/ns/net').stat().st_ino} {REVISION}"
    if Path("/policy/ready").read_text().strip() != expected:
        raise RuntimeError("Web guest requires the matching isolated egress namespace.")


if __name__ == "__main__":
    asyncio.run(main())
