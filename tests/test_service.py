import asyncio
from collections import Counter
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from aiohttp import web, WSServerHandshakeError
from aiohttp.test_utils import AioHTTPTestCase, TestClient, TestServer

from environments import DEFAULT_PROFILE, REVISION, MAX_FILE, decode_job, resolve
from web import MAX_UPLOADS, Service
import worker

ORIGIN = "https://sandbox.test"
ALICE = {"X-C4-Subject": "alice", "Origin": ORIGIN}
BOB = {"X-C4-Subject": "bob", "Origin": ORIGIN}
POST = "/api/sessions?name=example&mode=inspect"
DEBIAN, DEFAULTS = resolve(DEFAULT_PROFILE, "inspect", {})


class ServiceTests(AioHTTPTestCase):
    async def get_application(self):
        self.service = Service(ORIGIN)
        return self.service.app()

    async def submit(self, user):
        response = await self.client.post(POST, data=b"test", headers=user)
        self.assertEqual(response.status, 201)
        return "/api/sessions/" + (await response.json())["id"]

    async def test_auth_origin_and_size(self):
        self.assertEqual((await self.client.get("/api/sessions")).status, 401)
        for headers, data, status in [
            ({}, b"a", 401), ({"X-C4-Subject": "alice"}, b"a", 403),
            (ALICE | {"Origin": "https://not-sandbox.test"}, b"a", 403),
            (ALICE | {"Content-Type": "text/plain"}, b"a", 415),
            (ALICE | {"Content-Encoding": "gzip"}, b"not a compressed file", 415),
            (ALICE, b"", 400), (ALICE, BytesIO(b"x" * (MAX_FILE + 1)), 413),
        ]:
            response = await self.client.post(POST, headers=headers, data=data)
            self.assertEqual(response.status, status)
        self.assertFalse(self.service.pool.jobs)

    async def test_parallel_uploads_and_file_limit(self):
        for _ in range(MAX_UPLOADS):
            await self.service.uploads.acquire()
        busy = await self.client.post(POST, headers=ALICE, data=b"test")
        self.assertEqual(busy.status, 429)
        self.assertFalse(self.service.pool.jobs)
        self.service.uploads.release()
        accepted = await self.client.post(POST, headers=ALICE, data=BytesIO(b"x" * MAX_FILE))
        self.assertEqual(accepted.status, 201)
        self.assertEqual((await accepted.json())["size"], MAX_FILE)

    async def test_hundred_operators_with_two_busy_workers(self):
        broker = web.Application()
        broker.router.add_get("/", self.service.register)
        async with TestClient(TestServer(broker)) as workers:
            channels = []
            for user in (ALICE, BOB):
                channel = await workers.ws_connect("/?revision=" + REVISION)
                channels.append(channel)
                await self.submit(user)
                await self.service.assign(self.service.slots[-1])
                self.assertEqual(decode_job(await channel.receive_bytes(), "linux"), (DEBIAN, DEFAULTS, "inspect", b"test"))
                await channel.send_str("ready")

            async def join(index):
                headers = {"X-C4-Subject": f"operator-{index}", "Origin": ORIGIN}
                async with self.client.post(POST, data=b"example", headers=headers) as response:
                    await response.read()
                    return response.status

            results = await asyncio.gather(*(join(i) for i in range(98)))
            self.assertEqual(Counter(results), {201: 32, 429: 66})
            stats = await (await self.client.get("/api/sessions", headers=ALICE)).json()
            self.assertEqual((stats["workers"], stats["busy"], stats["queued"]), (2, 2, 32))
            self.assertEqual([j["status"] for j in stats["sessions"]], ["running"])
            for channel in channels:
                await channel.close()

    async def test_private_reports_and_cancel(self):
        path = await self.submit(ALICE)
        self.assertEqual((await self.client.post(POST, data=b"a", headers=ALICE)).status, 409)
        self.assertEqual((await (await self.client.get("/api/sessions", headers=BOB)).json())["sessions"], [])
        for method, suffix in [("GET", ""), ("GET", "/report"), ("GET", "/desktop"), ("DELETE", "")]:
            response = await self.client.request(method, path + suffix, headers=BOB)
            self.assertEqual(response.status, 404)
        response = await self.client.delete(path, headers=ALICE)
        self.assertEqual((await response.json())["status"], "cancelled")
        self.assertIsNone(self.service.pool.claim(monotonic()))
        report = await self.client.get(path + "/report", headers=ALICE)
        self.assertTrue(report.headers["Content-Disposition"].startswith("attachment;"))
        self.assertNotIn("alice", await report.text())

    async def test_worker_relay_disconnect_and_reassignment(self):
        broker = web.Application()
        broker.router.add_get("/", self.service.register)
        async with TestClient(TestServer(broker)) as test:
            channel = await test.ws_connect("/?revision=" + REVISION)
            path = await self.submit(ALICE)
            next_path = await self.submit(BOB)
            await self.service.assign(self.service.slots[0])
            self.assertEqual(decode_job(await channel.receive_bytes(), "linux"), (DEBIAN, DEFAULTS, "inspect", b"test"))
            await channel.send_str("ready")
            await channel.send_str('trace:45   mkdir("test", 0755) = 0')
            for headers, code in [(BOB, 404), (ALICE | {"Origin": "https://invalid.test"}, 403)]:
                with self.assertRaises(WSServerHandshakeError) as caught:
                    await self.client.ws_connect(path + "/desktop", headers=headers)
                self.assertEqual(caught.exception.status, code)
            client = await self.client.ws_connect(path + "/desktop", headers=ALICE)
            tag = bytes.fromhex((await channel.receive_str()).removeprefix("attach:"))
            with self.assertRaises(WSServerHandshakeError) as duplicate:
                await self.client.ws_connect(path + "/desktop", headers=ALICE)
            self.assertEqual(duplicate.exception.status, 409)
            await channel.send_bytes(b"00000000ignored")
            await channel.send_bytes(tag + b"screen")
            self.assertEqual(await client.receive_bytes(), b"screen")
            await client.send_bytes(b"click")
            self.assertEqual(await channel.receive_bytes(), tag + b"click")
            await client.close()
            self.assertEqual(await channel.receive_str(), "detach")
            report = await self.client.get(path, headers=ALICE)
            self.assertEqual((await report.json())["events"][0]["pid"], 45)
            await channel.close()
            self.assertEqual((await (await self.client.get(path, headers=ALICE)).json())["status"], "failed")
            channel = await test.ws_connect("/?revision=" + REVISION)
            await self.service.assign(self.service.slots[-1])
            self.assertEqual(decode_job(await channel.receive_bytes(), "linux"), (DEBIAN, DEFAULTS, "inspect", b"test"))
            self.assertTrue(next_path.endswith(self.service.slots[-1].job.id))
            await channel.close()


class WorkerTests(unittest.TestCase):
    def test_no_disk_or_sample_in_command(self):
        cmd = worker.command(Path("/tmp/vm"), "/tmp/vm/ramdisk", DEBIAN, DEFAULTS)
        self.assertIn("user,model=virtio-net-pci", cmd[cmd.index("-nic") + 1])
        self.assertEqual(cmd[cmd.index("-monitor") + 1], "none")
        self.assertIn("pc,accel=kvm", cmd)
        self.assertNotIn("-drive", cmd)
        self.assertIn("unix:/tmp/vm/display", cmd)

    def test_cpio_follows_the_padded_initramfs(self):
        with TemporaryDirectory() as name:
            d = Path(name)
            guest = d / "guest.gz"
            guest.write_bytes(b"xyz")

            def write_archive(args, *, input, stdout, cwd, check):
                import os
                self.assertEqual(input, b"sample\nmode\n")
                self.assertEqual(cwd, d)
                self.assertEqual((cwd / "sample").read_bytes(), b"test")
                os.write(stdout.fileno(), b"070701")

            with patch.object(worker, "Path", return_value=guest), patch.object(worker.subprocess, "run", write_archive):
                archive = worker.stage(d, DEBIAN, "inspect", b"test")
            self.assertEqual(archive.read_bytes(), b"xyz\000070701")
