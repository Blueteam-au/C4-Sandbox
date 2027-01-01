"""Operator API and desktop relay. The broker has no TCP listener."""

import asyncio
import json
from contextlib import suppress
from functools import partial
import os
from pathlib import Path
import secrets
from time import monotonic

from aiohttp import web, WSMsgType

from catalog import unique_fields
from environments import (CAPE, CAPE_MODES, CONFIG, DEFAULT_PROFILE, LIMITS, MAX_FILE,
                          PROFILES, REVISION, SETTING_KEYS, cape_choices, cape_environment, encode_job)
from jobs import CAPTURE, Pool, Rejected

STATIC = Path(__file__).parent / "static"
PCAPS = Path("/pcaps")
MAX_UPLOADS = LIMITS["parallel_uploads"]


class Slot:
    """One authenticated-by-filesystem worker connection serves exactly one job."""
    def __init__(self, channel, pool):
        self.channel = channel
        self.pool = pool
        self.job = None
        self.viewer = None
        self.tag = None

    async def relay(self, frame):
        job = self.job
        if job is None or job.ended is not None:
            return
        if self.pool == "cape" and frame.type == WSMsgType.TEXT and not frame.data.startswith("closed:"):
            try:
                data = json.loads(frame.data)
                if not isinstance(data, dict):
                    raise ValueError()
                job.accept(data, monotonic())
            except (KeyError, TypeError, ValueError, RecursionError):
                job.finish("failed", monotonic())
            if not job.desktop and self.viewer is not None:
                await self.viewer.close()
            return
        if self.pool == "cape" and not job.desktop:
            return
        viewer = self.viewer
        if frame.type == WSMsgType.BINARY:
            if viewer is not None and frame.data[:8] == self.tag:
                try:
                    async with asyncio.timeout(3):
                        await viewer.send_bytes(frame.data[8:])
                except (ConnectionError, TimeoutError):
                    await viewer.close()
        elif frame.type == WSMsgType.TEXT:
            if frame.data == "ready" and job.status == "booting":
                job.ready(monotonic())
            elif frame.data == "done":
                job.finish("completed" if job.started else "failed", monotonic())
            elif frame.data.startswith("trace:"):
                job.observe(frame.data[6:], monotonic())
            elif viewer is not None and frame.data == "closed:" + self.tag.hex():
                await viewer.close()

    async def attach(self, request):
        if self.viewer is not None:
            raise web.HTTPConflict(text="This desktop is already open.")
        ws = web.WebSocketResponse(compress=False, heartbeat=20, max_msg_size=1 << 20)
        self.viewer = ws
        self.tag = secrets.token_bytes(8)
        try:
            await ws.prepare(request)
            await self.channel.send_str("attach:" + self.tag.hex())
            async for message in ws:
                if self.job.ended is not None or (self.pool == "cape" and not self.job.desktop):
                    break
                if message.type == WSMsgType.BINARY:
                    await self.channel.send_bytes(self.tag + message.data)
        finally:
            self.viewer = None
            self.tag = None
            if not self.channel.closed:
                with suppress(ConnectionError):
                    await self.channel.send_str("detach")
        return ws


class Service:
    def __init__(self, origin, *, linux=True, windows=False, cape=False):
        self.origin = origin
        self.sockets = {}
        if linux:
            self.sockets["linux"] = Path("/broker/worker.sock")
        if windows:
            self.sockets["windows"] = Path("/windows-broker/worker.sock")
        if cape:
            self.sockets["cape"] = Path("/cape-broker/worker.sock")
        self.pool = Pool()
        self.slots = []
        self.uploads = asyncio.Semaphore(MAX_UPLOADS)

    async def register(self, request, *, pool="linux"):
        if request.query.get("revision") != REVISION:
            raise web.HTTPConflict(text="Worker configuration mismatch.")
        # Interactive workers stream individual calls. CAPEv2 returns one bounded report.
        maximum = (1 << 20) if pool == "cape" else (128 << 10)
        channel = web.WebSocketResponse(heartbeat=15, compress=False, max_msg_size=maximum)
        await channel.prepare(request)
        slot = Slot(channel, pool)
        self.slots.append(slot)
        try:
            async for frame in channel:
                await slot.relay(frame)
        finally:
            self.slots.remove(slot)
            if slot.job:
                slot.job.finish("failed", monotonic())
            if slot.viewer is not None:
                await slot.viewer.close()
        return channel

    async def assign(self, slot):
        if slot.channel.closed:
            return
        if slot.job:
            if slot.job.ended is not None:
                await slot.channel.close()
            return
        job = self.pool.claim(monotonic(), slot.pool)
        if job:
            slot.job = job
            try:
                async with asyncio.timeout(3):
                    await slot.channel.send_bytes(encode_job(job))
            except (ConnectionError, TimeoutError):
                job.finish("failed", monotonic())
            finally:
                job.sample = b""

    async def schedule(self):
        while True:
            self.pool.expire(monotonic())
            await asyncio.gather(*(self.assign(s) for s in self.slots))
            await asyncio.sleep(.25)

    async def start_broker(self, pool, socket):
        broker = web.Application()
        broker.router.add_get("/v1", partial(self.register, pool=pool))
        runner = web.AppRunner(broker, access_log=None)
        await runner.setup()
        socket.unlink(missing_ok=True)
        await web.UnixSite(runner, socket).start()
        return runner

    async def lifecycle(self, app):
        runners = [await self.start_broker(pool, socket) for pool, socket in self.sockets.items()]
        task = asyncio.create_task(self.schedule())
        try:
            yield
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            await asyncio.gather(*(s.channel.close() for s in self.slots))
            await asyncio.gather(*(runner.cleanup() for runner in runners))

    def owner(self, request):
        subject = request.headers.get("X-C4-Subject")
        if not subject:
            raise web.HTTPUnauthorized()
        if request.method != "GET" or request.path.endswith("/desktop"):
            if request.headers.get("Origin") != self.origin:
                raise web.HTTPForbidden()
        return subject

    async def index(self, request):
        self.owner(request)
        return web.FileResponse(STATIC / "index.html")

    async def sessions(self, request):
        owner = self.owner(request)
        if request.method == "POST":
            if request.headers.get("X-C4-Environment", REVISION) != REVISION:
                raise web.HTTPConflict(text="Guest settings changed. Review the environment before starting.")
            query = request.query
            if len(query) != len(set(query)) or set(query).difference({"name", "mode", "profile", *SETTING_KEYS}):
                raise web.HTTPBadRequest(text="Unsupported or duplicate submission option.")
            mode = query.get("mode", "")
            options = request.headers.getall("X-C4-CAPE-Settings", [])
            if options:
                try:
                    if mode != "cape-submit" or len(options) != 1 or len(options[0]) > 1024:
                        raise ValueError
                    chosen = json.loads(options[0], object_pairs_hook=unique_fields)
                    if not isinstance(chosen, dict):
                        raise ValueError
                except (ValueError, RecursionError):
                    raise web.HTTPBadRequest(text="Invalid CAPEv2 run settings.") from None
            else:
                chosen = None
            values = {name: query[name] for name in SETTING_KEYS if name in query}
            if mode in CAPE_MODES:
                profile_id = query.get("profile")
                if "cape" not in self.sockets or values:
                    raise web.HTTPBadRequest(text="Select an available CAPEv2 option.")
                try:
                    cape_environment(mode, profile_id, chosen)
                except ValueError as error:
                    raise web.HTTPBadRequest(text=str(error)) from None
            else:
                profile_id = query.get("profile", DEFAULT_PROFILE)
                profile = PROFILES.get(profile_id)
                if not profile or profile.pool not in self.sockets:
                    raise web.HTTPBadRequest(text="Select an enabled operating system.")
            if request.content_type != "application/octet-stream" or request.headers.get("Content-Encoding"):
                raise web.HTTPUnsupportedMediaType()
            if self.uploads.locked():
                raise web.HTTPTooManyRequests(text="Uploads are busy. Try again shortly.")
            try:
                async with self.uploads, asyncio.timeout(LIMITS["upload_timeout"]):
                    sample = await request.read()
            except TimeoutError:
                raise web.HTTPRequestTimeout(text="Upload timed out.")
            if len(sample) > MAX_FILE:
                raise web.HTTPRequestEntityTooLarge(max_size=MAX_FILE, actual_size=len(sample))
            try:
                job = self.pool.submit(owner, query.get("name", ""), mode, sample, monotonic(), profile_id,
                                       cape_settings=chosen, **values)
            except Rejected as error:
                return web.Response(text=str(error), status=error.status)
            return web.json_response(job.summary(monotonic()), status=201)
        jobs = list(self.pool.jobs.values())
        pools = {}
        for name in self.sockets:
            slots = [s for s in self.slots if s.pool == name]
            pools[name] = dict(workers=len(slots), busy=sum(s.job is not None for s in slots),
                               queued=sum(j.status == "queued" and j.profile.pool == name for j in jobs))
        cape = None
        if "cape" in self.sockets:
            cape = {"environments": [
                {key: entry[key] for key in ("id", "label", "platform", "analysis_seconds", "live") if key in entry}
                | {"choices": cape_choices(entry), "managed": "managed" in CAPE}
                for entry in CAPE["environments"]
            ] if CAPE["api_url"] or "managed" in CAPE else []}
        return web.json_response(dict(
            cape=cape,
            pools=pools, profiles=[p.describe() for p in PROFILES.values() if p.pool in self.sockets],
            config_revision=REVISION, default_profile=DEFAULT_PROFILE,
            upload_mib=LIMITS["upload_mib"], event_limit=LIMITS["events"],
            retention=LIMITS["retention"], retained_reports=LIMITS["retained_reports"],
            workers=len(self.slots), busy=sum(s.job is not None for s in self.slots),
            queued=sum(j.status == "queued" for j in jobs),
            sessions=[j.summary(monotonic()) for j in reversed(jobs) if j.owner == owner],
        ))

    async def session(self, request):
        job = self.pool.find(self.owner(request), request.match_info["job"])
        if not job:
            raise web.HTTPNotFound()
        if request.method == "DELETE":
            job.finish("cancelled" if job.status == "queued" else "stopped", monotonic())
            if getattr(job, "cape", {}).get("phase") == "preparing":
                for slot in list(self.slots):
                    if slot.job is job and not slot.channel.closed:
                        await slot.channel.close()
        if request.path.endswith("/pcap"):
            capture = getattr(job, "capture", None)
            if not isinstance(capture, str) or not CAPTURE.fullmatch(capture):
                raise web.HTTPNotFound()
            path = PCAPS / capture
            if path.is_symlink() or not path.is_file():
                raise web.HTTPNotFound()
            return web.FileResponse(path, headers={
                "Content-Disposition": f'attachment; filename="sandbox-{job.id}.pcap"',
                "Content-Type": "application/vnd.tcpdump.pcap"})
        if request.path.endswith("/desktop"):
            if job.profile.pool == "cape" and not job.desktop:
                raise web.HTTPConflict(text="No live CAPEv2 desktop is available for this task.")
            for slot in self.slots:
                if slot.job is job and job.status == "running":
                    return await slot.attach(request)
            raise web.HTTPConflict()
        after = request.query.get("after", "0")
        if len(after) > 6 or not after.isdecimal():
            raise web.HTTPBadRequest()
        info = job.summary(monotonic())
        if job.status == "queued":
            pending = [j for j in self.pool.jobs.values()
                       if j.status == "queued" and j.profile.pool == job.profile.pool]
            info["position"] = pending.index(job) + 1
        report = request.path.endswith("/report")
        # Final events replace the provisional stream, even when the cursor is past the new end.
        if job.profile.pool == "cape" and job.findings is not None and request.query.get("preview") == "1":
            after = "0"
            info["reset_events"] = True
        info["events"] = job.events if report else job.events[int(after):]
        headers = {}
        if job.profile.pool == "cape":
            info["findings"] = job.findings
        if report:
            headers["Content-Disposition"] = f'attachment; filename="sandbox-{job.id}.json"'
            info["environment"] = (job.profile.label if job.profile.pool == "cape" else
                                   f"{job.profile.label} x86-64, {job.profile.network}")
        return web.json_response(info, headers=headers)

    def app(self):
        app = web.Application(client_max_size=MAX_FILE + 1, handler_args={"auto_decompress": False})
        app.router.add_get("/", self.index)
        app.router.add_static("/static/", STATIC)
        app.router.add_get("/api/sessions", self.sessions, allow_head=False)
        app.router.add_post("/api/sessions", self.sessions)
        path = "/api/sessions/{job}"
        for suffix in ("", "/desktop", "/report", "/pcap"):
            app.router.add_get(path + suffix, self.session, allow_head=False)
        app.router.add_delete(path, self.session)
        return app


if __name__ == "__main__":
    service = Service("https://" + os.environ["HOSTNAME_C4"],
                      linux=bool(CONFIG["linux"]["workers"]), windows=bool(CONFIG["windows"]["workers"]),
                      cape=bool(CAPE["workers"]))
    app = service.app()
    app.cleanup_ctx.append(service.lifecycle)
    web.run_app(app, port=8080, access_log=None)
