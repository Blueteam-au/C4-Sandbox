"""Optional Windows worker. Only the controller has an AWS identity."""

import asyncio
import base64
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import ssl
import struct
import subprocess
from tempfile import TemporaryDirectory

from aiohttp import ClientSession, UnixConnector, WSMsgType
import boto3
from botocore.config import Config

from catalog import require
from egress import excluded
from environments import CONFIG, MAX_FILE, PROFILES, REVISION, decode_job
from windows_ec2 import Cloud
from worker import controls, forward, trace

WINDOWS = CONFIG["windows"]
RELAY = Path("/relay")


def identity(directory):
    """A short-lived, controller-only TLS key. Send just the public certificate to EC2Launch."""
    cert, key = directory / "server.pem", directory / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=c4-sandbox", "-keyout", str(key), "-out", str(cert)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(cert, key)
    public = base64.b64encode(ssl.PEM_cert_to_DER_cert(cert.read_text())).decode("ascii")
    key.unlink()
    return context, public


def bootstrap(template, cloud, settings, public, lease, blocked):
    # This template never receives a password, user-supplied name or file contents.
    values = dict(CONTROLLER=cloud.controller, CERTIFICATE=public, PORT=cloud.port, LEASE=lease,
                  WATCHDOG=cloud.profile.boot_timeout + settings.duration + 60, MAX_FILE=MAX_FILE,
                  DNS=",".join(cloud.web["dns"]) if cloud.profile.network == "web" else "",
                  BLOCKED=",".join(map(str, blocked)))
    script = re.sub(r"@([A-Z_]+)@", lambda m: str(values[m[1]]), template)
    data = "<powershell>\n" + script + "\n</powershell>\n<detach>true</detach>"
    require(len(data.encode()) <= 16384, "EC2 bootstrap exceeds the user data limit.")
    return data


async def connect_collector(address, port, context):
    """Dial only our EC2 private address. The guest authenticates the controller with TLS."""
    loop = asyncio.get_running_loop()
    while True:
        sock = socket.socket(socket.AF_INET)
        sock.setblocking(False)
        try:
            async with asyncio.timeout(4):
                await loop.sock_connect(sock, (address, port))
        except OSError:
            sock.close()
            await asyncio.sleep(2)
            continue
        except BaseException:
            sock.close()
            raise
        break
    reader = asyncio.StreamReader(limit=4096)
    protocol = asyncio.StreamReaderProtocol(reader)
    # The TCP listener is on Windows, which acts as the TLS client. There is
    # no listener on the controller interface and no guest-initiated C4 route.
    try:
        transport, _ = await loop.connect_accepted_socket(lambda: protocol, sock, ssl=context,
                                                           ssl_handshake_timeout=10)
    except BaseException:
        sock.close()
        raise
    return reader, asyncio.StreamWriter(transport, protocol, reader, loop)


class CleanupFailed(RuntimeError):
    pass


async def release(launch, cloud, lease):
    try:
        result, = await asyncio.gather(launch, return_exceptions=True)
        if isinstance(result, BaseException):
            await asyncio.to_thread(cloud.reconcile, lease)
        else:
            await asyncio.to_thread(cloud.terminate, result[0])
    except Exception as error:
        raise CleanupFailed("Could not confirm EC2 termination.") from error


@asynccontextmanager
async def instance(cloud, lease, user_data):
    # An in-flight SDK call outlives task cancellation. Recover its exact result
    # and finish termination before advertising capacity for the next job.
    launch = asyncio.create_task(asyncio.to_thread(cloud.launch, lease, user_data))
    try:
        yield await asyncio.shield(launch)
    finally:
        cleanup = asyncio.create_task(release(launch, cloud, lease))
        try:
            await asyncio.shield(cleanup)
        except asyncio.CancelledError:
            await cleanup
            raise


async def provision(cloud, instance_id, address, lease, sample, settings, context, viewer):
    reader, writer = await connect_collector(address, cloud.port, context)
    try:
        require((await reader.readline()).strip() == lease.encode(), "Unexpected Windows lease.")
        await asyncio.to_thread(cloud.seal, instance_id, address)
        password = secrets.token_urlsafe(24) + "aA1!"
        writer.write(password.encode("ascii") + struct.pack("<I", len(sample)))
        writer.write(sample)
        await writer.drain()
        status = await reader.readline()
        match = re.fullmatch(rb"C4_RDP ([0-9a-f]{64})\r?\n", status)
        require(match, "Windows provisioning failed.")
        desktop = dict(lease=lease, resolution=settings.resolution, fingerprint=match[1].decode(), password=password)
        viewer.write(json.dumps(desktop).encode() + b"\n")
        await viewer.drain()
        return reader, writer
    except BaseException:
        writer.close()
        raise


async def analyse(channel, cloud, viewer, settings, body, lease, template, blocked):
    with TemporaryDirectory() as tmp:
        context, public = await asyncio.to_thread(identity, Path(tmp))
    data = bootstrap(template, cloud, settings, public, lease, blocked)
    async with instance(cloud, lease, data) as (instance_id, address):
        collector = await provision(cloud, instance_id, address, lease, body, settings, context, viewer[1])
        tasks = []
        try:
            desktop = await asyncio.open_connection(address, 3389)
            stream = asyncio.create_task(forward(viewer, desktop))
            events = asyncio.create_task(trace(collector[0], channel))
            tasks = [stream, events]
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
            if stream in done and not channel.closed:
                await channel.send_str("done")
        finally:
            collector[1].close()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            await channel.close()


async def handle(channel, viewer, clouds, template, blocked):
    incoming = asyncio.create_task(channel.receive())
    closed = asyncio.create_task(viewer[0].read(1))
    try:
        done, _ = await asyncio.wait([incoming, closed], return_when=asyncio.FIRST_COMPLETED)
        if closed in done:
            return
        message = incoming.result()
    finally:
        incoming.cancel()
        closed.cancel()
        await asyncio.gather(incoming, closed, return_exceptions=True)
    if message.type != WSMsgType.BINARY:
        return
    profile, settings, _, body = decode_job(message.data, "windows")
    lease = secrets.token_hex(16)
    directory = RELAY / lease
    directory.mkdir(mode=0o700)
    try:
        task = asyncio.create_task(analyse(channel, clouds[profile.id], viewer, settings,
                                           body, lease, template, blocked))
        control = asyncio.create_task(controls(directory, channel))
        try:
            done, _ = await asyncio.wait([task, control], timeout=profile.boot_timeout + settings.duration + 10,
                                         return_when=asyncio.FIRST_COMPLETED)
            for done_task in done:
                done_task.result()
        finally:
            for pending in (task, control):
                if not pending.done():
                    pending.cancel()
            results = await asyncio.gather(task, control, return_exceptions=True)
            if isinstance(results[0], CleanupFailed):
                raise results[0]
    finally:
        (directory / "display").unlink(missing_ok=True)
        directory.rmdir()


def client(directory):
    # Use the SDK's refreshable role provider. No static key files are mounted.
    config = directory / "aws-config"
    config.write_text("[profile sandbox]\ncredential_source=Ec2InstanceMetadata\nrole_arn=" +
                      WINDOWS["role_arn"] + "\nregion=" + WINDOWS["region"] + "\n")
    os.environ["AWS_CONFIG_FILE"] = str(config)
    return boto3.Session(profile_name="sandbox").client(
        "ec2", config=Config(connect_timeout=5, read_timeout=15, retries={"total_max_attempts": 3}))


async def main(directory):
    require(WINDOWS["workers"], "Windows workers are disabled.")
    api = client(directory)
    edges = os.environ["C4_DENY_IPS"].split()
    require(edges, "The Windows pool requires the C4 edge addresses.")
    clouds = {p.id: Cloud(api, os.environ["C4_PRIVATE_IP"], p, edges=edges)
              for p in PROFILES.values() if p.pool == "windows"}
    # Reclaim any previous leases even if DNS, the AMI or the network policy
    # subsequently fails the checks for admitting new work.
    next(iter(clouds.values())).reconcile()
    template = Path("windows.ps1").read_text(encoding="utf-8")
    blocked = excluded(CONFIG["web"], edges)
    for cloud in clouds.values():
        cloud.check()
    active = set()
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)

    async def serve(reader, writer):
        task = asyncio.current_task()
        if len(active) >= WINDOWS["workers"]:
            writer.close()
            return
        active.add(task)
        try:
            connector = UnixConnector(path="/windows-broker/worker.sock")
            async with ClientSession(connector=connector) as session:
                async with session.ws_connect("http://broker/v1?revision=" + REVISION, heartbeat=15,
                                              max_msg_size=MAX_FILE + 1024) as channel:
                    await handle(channel, (reader, writer), clouds, template, blocked)
        except CleanupFailed:
            # Restart into reconciliation instead of oversubscribing the pool.
            print("EC2 termination unconfirmed. Pausing Windows admission for reconciliation.", flush=True)
            stop.set()
        except Exception as error:
            # Never include provisioning data or guest output in service logs.
            print("Windows worker error", type(error).__name__, flush=True)
        finally:
            writer.close()
            active.discard(task)

    path = RELAY / "viewer.sock"
    path.unlink(missing_ok=True)
    server = await asyncio.start_unix_server(serve, path)
    path.chmod(0o600)
    async with server:
        await stop.wait()
        server.close()
        for task in active:
            task.cancel()
        await asyncio.gather(*active, return_exceptions=True)


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        asyncio.run(main(Path(tmp)))
