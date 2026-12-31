"""Live CAPE uses temporary local endpoints, synthetic evidence and test identities only."""

import asyncio
from copy import deepcopy
from functools import partial
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from aiohttp import web, WSServerHandshakeError
from aiohttp.test_utils import AioHTTPTestCase, TestServer, TestClient

from cape_report import load_report
from catalog import catalog
from environments import CAPE, CONFIG, REVISION
from jobs import Pool
from web import Service

ENV = dict(id="live", label="Lab", machine="guest-a", platform="linux", analysis_seconds=60, live=True)
SETTINGS = dict(workers=1, api_url="https://192.168.10.10/apiv2", environments=[ENV], poll_seconds=2)
BODY = b"benign"
CHECKSUM = sha256(BODY).hexdigest()
ORIGIN = "https://console.test"
OWNER = {"X-C4-Subject": "operator", "Origin": ORIGIN}
EVENT = dict(kind="process", group="start", call="execve", target="/bin/cp", pid=17, ms=250)
REPORT = dict(info=dict(id=42, category="file", machine={"platform": "linux"}, duration=12),
              target=dict(file={"sha256": CHECKSUM, "name": "sample.elf"}),
              behavior=dict(processes=[dict(process_id=12, process_name="final")]))


def active():
    pool = Pool()
    job = pool.submit("operator", "sample.elf", "cape-submit", BODY, 0, "live")
    pool.claim(1, "cape")
    job.accept({"task_id": 42, "phase": "pending"}, 2)
    job.accept({"task_id": 42, "phase": "running"}, 3)
    return job


class CatalogTests(unittest.TestCase):
    def test_live_requires_a_named_linux_machine_and_private_api(self):
        config = deepcopy(CONFIG)
        config["cape"].update(deepcopy(SETTINGS))
        catalog(config)
        for change in ({"machine": ""}, {"platform": ""}, {"platform": "windows"}, {"live": "yes"},
                       {"live": 1}, {"desktop": "/private"}):
            config["cape"]["environments"] = [ENV | change]
            with self.subTest(change=change), self.assertRaises(ValueError):
                catalog(config)
        config["cape"].update(api_url="", environments=[ENV])
        with self.assertRaises(ValueError):
            catalog(config)
        config["cape"]["environments"] = [ENV | {"live": False}]
        catalog(config)

    def test_task_binding_event_limits_and_no_live_log_after_report(self):
        with patch.dict(CAPE, SETTINGS), patch("jobs.MAX_EVENTS", 1):
            job = active()
            self.assertFalse(job.desktop)
            job.accept({"task_id": 42, "live": "connected"}, 4)
            self.assertTrue(job.desktop)
            job.accept({"task_id": 42, "events": [EVENT, EVENT]}, 5)
            self.assertEqual(len(job.events), 1)
            self.assertTrue(job.truncated)
            self.assertGreaterEqual(job.summary(6)["elapsed_ms"], 2000)
            job.accept({"task_id": 42, "phase": "completed"}, 7)
            self.assertFalse(job.desktop)
            job.accept({"task_id": 42, "phase": "reported"}, 8)
            job.accept({"report": load_report(json.dumps(REPORT).encode(), max_bytes=3000, max_events=1)}, 9)
            job.accept({"task_id": 42, "events": [EVENT]}, 10)
            self.assertEqual(job.status, "completed")
            self.assertEqual([e["target"] for e in job.events], ["final"])
            self.assertFalse(job.truncated)

    def test_bad_live_messages_cannot_unlock_a_job(self):
        with patch.dict(CAPE, SETTINGS):
            for frame in ({"task_id": 43, "live": "connected"}, {"task_id": 42, "events": [EVENT]},
                          {"task_id": 42, "live": "other"}):
                job = active()
                job.accept(frame, 4)
                self.assertFalse(job.desktop)
                self.assertFalse(job.events)
            with patch.dict(CAPE, environments=[ENV | {"live": False}]):
                job = active()
                job.accept({"task_id": 42, "live": "connected"}, 4)
                self.assertFalse(job.desktop)
            job = active()
            job.accept({"task_id": 42, "live": "connected"}, 4)
            job.accept({"task_id": 42, "events": [EVENT | {"arguments": "raw buffer"}]}, 5)
            self.assertFalse(job.events)
            self.assertTrue(job.summary(5)["telemetry"]["gap"])

    def test_stop_tracking_closes_live_state_and_keeps_preview_identified(self):
        with patch.dict(CAPE, SETTINGS):
            job = active()
            job.accept({"task_id": 42, "live": "connected"}, 4)
            job.accept({"task_id": 42, "events": [EVENT]}, 5)
            job.finish("stopped", 6)
            summary = job.summary(7)
            self.assertEqual(summary["cape"]["live"], "ended")
            self.assertIn("preview", summary["coverage"])
            self.assertFalse(job.desktop)
            self.assertIsNone(job.findings)


class ConsoleTests(AioHTTPTestCase):
    async def get_application(self):
        self.enterContext(patch.dict(CAPE, SETTINGS))
        self.service = Service(ORIGIN, cape=True)
        return self.service.app()

    async def test_only_owner_can_use_a_single_active_viewer_and_final_cursor_resets(self):
        broker = web.Application()
        broker.router.add_get("/v1", partial(self.service.register, pool="cape"))
        async with TestClient(TestServer(broker)) as workers:
            channel = await workers.ws_connect("/v1?revision=" + REVISION)
            menu = await (await self.client.get("/api/sessions", headers=OWNER)).json()
            first = menu["cape"]["environments"][0]
            self.assertTrue(first["live"])
            self.assertNotIn("machine", first)
            job = self.service.pool.submit("operator", "sample.elf", "cape-submit", BODY, monotonic(), "live")
            path = "/api/sessions/" + job.id
            slot, = self.service.slots
            await self.service.assign(slot)
            await channel.receive_bytes()
            await channel.send_json({"task_id": 42, "phase": "running"})
            with self.assertRaises(WSServerHandshakeError):
                await self.client.ws_connect(path + "/desktop", headers=OWNER)
            await channel.send_json({"task_id": 42, "live": "connected"})
            await channel.send_json({"task_id": 42, "events": [EVENT]})
            async with asyncio.timeout(3):
                while not job.events:
                    await asyncio.sleep(.01)
            for changed, code in (({"X-C4-Subject": "second"}, 404), ({"Origin": "https://different.test"}, 403)):
                with self.assertRaises(WSServerHandshakeError) as rejected:
                    await self.client.ws_connect(path + "/desktop", headers=OWNER | changed)
                self.assertEqual(rejected.exception.status, code)
            ws = await self.client.ws_connect(path + "/desktop", headers=OWNER)
            tag = bytes.fromhex((await channel.receive_str()).removeprefix("attach:"))
            with self.assertRaises(WSServerHandshakeError) as conflict:
                await self.client.ws_connect(path + "/desktop", headers=OWNER)
            self.assertEqual(conflict.exception.status, 409)
            await ws.send_bytes(b"key")
            self.assertEqual(await channel.receive_bytes(), tag + b"key")
            await channel.send_bytes(b"stale000frame")
            await channel.send_bytes(tag + b"display")
            self.assertEqual(await ws.receive_bytes(timeout=2), b"display")
            await channel.send_json({"task_id": 42, "phase": "reported"})
            await ws.receive(timeout=2)
            self.assertTrue(ws.closed)
            await channel.send_json({"report": load_report(json.dumps(REPORT).encode(), max_bytes=3000, max_events=8)})
            async with asyncio.timeout(3):
                while job.ended is None:
                    await asyncio.sleep(.01)
            result = await (await self.client.get(path + "?after=1&preview=1", headers=OWNER)).json()
            self.assertTrue(result["reset_events"])
            self.assertEqual([e["target"] for e in result["events"]], ["final"])
            await channel.close()

class WorkerTests(AioHTTPTestCase):
    async def get_application(self):
        self.service = Service(ORIGIN, cape=True)
        return self.service.app()

    async def cycle(self, fault=None):
        from cape_worker import run

        observed = {}
        frames = []
        done = asyncio.Event()
        visual = asyncio.Event()

        async def create(request):
            self.assertEqual(request.headers.get("Authorization"), "Token fixture-only")
            form = await request.post()
            observed.update(custom=form.get("custom"), enforce=form.get("enforce_timeout"))
            return web.json_response({"data": {"task_ids": [42]}})

        async def status(request):
            return web.json_response({"data": "reported" if done.is_set() else "running"})

        async def stream(request):
            if fault == "missing":
                raise web.HTTPNotFound()
            if fault == "redirect":
                raise web.HTTPFound("/different")
            proof = request.headers.get("Authorization", "").removeprefix("Bearer ")
            observed["matches"] = observed["custom"] == "c4live-" + sha256(proof.encode()).hexdigest()
            ws = web.WebSocketResponse()
            await ws.prepare(request)
            await ws.send_json({"task_id": 42, "machine": ENV["machine"],
                                "sha256": CHECKSUM if not fault else "0" * 64})
            await ws.send_json({"events": [EVENT]})
            async for msg in ws:
                if msg.type == web.WSMsgType.TEXT and msg.data.startswith("attach:"):
                    tag = bytes.fromhex(msg.data[7:])
                    await ws.send_bytes(tag + b"display")
                if msg.type == web.WSMsgType.BINARY:
                    frames.append(msg.data[8:])
                    visual.set()
            return ws

        async def redirect_target(request):
            observed["redirected"] = True
            raise web.HTTPForbidden()

        async def report(request):
            return web.json_response(REPORT)

        server = web.Application()
        server.router.add_post("/apiv2/tasks/create/file/", create)
        server.router.add_get("/apiv2/tasks/status/42/", status)
        server.router.add_get("/apiv2/tasks/get/report/42/json/", report)
        server.router.add_get("/apiv2/c4/live/42/", stream)
        server.router.add_get("/different", redirect_target)
        broker = web.Application()
        broker.router.add_get("/v1", partial(self.service.register, pool="cape"))
        async with (asyncio.timeout(6), TestServer(server) as endpoint, TestClient(TestServer(broker)) as workers):
            with patch.dict(CAPE, SETTINGS, api_url=str(endpoint.make_url("/apiv2")), poll_seconds=.04):
                channel = await workers.ws_connect("/v1?revision=" + REVISION)
                job = self.service.pool.submit("operator", "sample.elf", "cape-submit", BODY, monotonic(), "live")
                await self.service.assign(self.service.slots[0])
                worker = asyncio.create_task(run(channel, ("fixture-only", True)))
                try:
                    while job.cape["phase"] != "running" and not job.ended:
                        await asyncio.sleep(.01)
                    self.assertEqual(observed.get("enforce"), "1")
                    self.assertRegex(observed.get("custom", ""), "^c4live-[a-f0-9]{64}$")
                    if fault:
                        while job.cape["live"] == "waiting":
                            await asyncio.sleep(.01)
                        self.assertFalse(job.desktop)
                        self.assertFalse(job.events)
                        self.assertNotIn("redirected", observed)
                    else:
                        while not job.events:
                            await asyncio.sleep(.01)
                        self.assertTrue(observed["matches"])
                        self.assertEqual(job.events[0]["target"], "/bin/cp")
                        self.assertIsNone(job.findings)
                        path = "/api/sessions/" + job.id
                        async with self.client.ws_connect(path + "/desktop", headers=OWNER) as desktop:
                            self.assertEqual(await desktop.receive_bytes(timeout=2), b"display")
                            await desktop.send_bytes(b"hello")
                            await visual.wait()
                        self.assertEqual(frames, [b"hello"])
                    done.set()
                    await worker
                    while job.ended is None:
                        await asyncio.sleep(.01)
                    self.assertEqual(job.status, "completed")
                    self.assertEqual([e["target"] for e in job.events], ["final"])
                    self.assertNotIn("fixture-only", json.dumps(job.summary(monotonic())))
                finally:
                    done.set()
                    worker.cancel()
                    await asyncio.gather(worker, return_exceptions=True)
                    await channel.close()

    async def test_connector_carries_events_and_interaction_before_reporting(self):
        await self.cycle()

    async def test_live_binding_error_keeps_report_available(self):
        await self.cycle("wrong file")

    async def test_websocket_does_not_follow_redirects(self):
        await self.cycle("redirect")

    async def test_unconfigured_companion_falls_back_to_report(self):
        await self.cycle("missing")
