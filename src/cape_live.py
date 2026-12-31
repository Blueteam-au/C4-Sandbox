"""One private, task-bound CAPE stream. Never expose the upstream address or proof to a browser."""

import asyncio
from hashlib import sha256
import json
import re
import secrets

import aiohttp


async def deny_redirect(session, context, params):
    # aiohttp follows WebSocket redirects by default. Never send the task proof to another endpoint.
    raise aiohttp.ClientConnectionError("Unexpected redirect")


class LiveRelay:
    def __init__(self, channel):
        self.channel = channel
        self.proof = secrets.token_hex(32)
        self.socket = None
        self.listener = None

    def prepare(self, form):
        # CAPE records only the verifier in its task metadata. Each submission has a fresh proof.
        form.add_field("custom", "c4live-" + sha256(self.proof.encode()).hexdigest())
        form.add_field("enforce_timeout", "1")

    def start(self, client, url, task, machine, checksum):
        if self.listener is None:
            self.listener = asyncio.create_task(self.listen(client, url, task, machine, checksum))

    async def stop(self):
        if self.listener:
            self.listener.cancel()
            await asyncio.gather(self.listener, return_exceptions=True)

    async def listen(self, client, url, task, machine, checksum):
        endpoint = f"{url}/c4/live/{task}/"
        headers = {"Authorization": "Bearer " + self.proof}
        connected = False
        try:
            # The scheduler publishes running before the auxiliary starts after snapshot restore.
            while True:
                try:
                    async with asyncio.timeout(8):
                        ws = await client.ws_connect(endpoint, headers=headers, heartbeat=10,
                                                     max_msg_size=256 << 10, compress=0)
                    break
                except aiohttp.WSServerHandshakeError as error:
                    if error.status not in (502, 503, 504):
                        raise
                    await asyncio.sleep(1)
            async with ws:
                hello = await ws.receive_json(timeout=5)
                if (not isinstance(hello, dict) or type(hello.get("task_id")) is not int
                        or hello != {"task_id": task, "machine": machine, "sha256": checksum}):
                    return
                connected = True
                self.socket = ws
                await self.channel.send_json(dict(task_id=task, live="connected"))
                async for frame in ws:
                    if frame.type == aiohttp.WSMsgType.BINARY:
                        if 8 < len(frame.data) <= 65544:
                            await self.channel.send_bytes(frame.data)
                    elif frame.type == aiohttp.WSMsgType.TEXT:
                        if re.fullmatch(r"closed:[0-9a-f]{16}", frame.data):
                            await self.channel.send_str(frame.data)
                            continue
                        data = json.loads(frame.data)
                        if not isinstance(data, dict) or not isinstance(data.get("events"), list):
                            return
                        await self.channel.send_json(dict(task_id=task, events=data["events"],
                                                          gap=bool(data.get("gap"))))
        except (aiohttp.ClientError, OSError, TimeoutError, ValueError, TypeError, RecursionError):
            # A missing bridge must not lose the report or cause a second submission.
            pass
        finally:
            self.socket = None
            if not self.channel.closed:
                await self.channel.send_json(dict(task_id=task, live="ended" if connected else "unavailable"))

    async def controls(self):
        async for frame in self.channel:
            ws = self.socket
            if ws is None or ws.closed:
                continue
            try:
                async with asyncio.timeout(3):
                    if frame.type == aiohttp.WSMsgType.BINARY and 8 < len(frame.data) <= 65544:
                        await ws.send_bytes(frame.data)
                    elif frame.type == aiohttp.WSMsgType.TEXT and re.fullmatch(r"attach:[0-9a-f]{16}|detach", frame.data):
                        await ws.send_str(frame.data)
            except (aiohttp.ClientError, OSError, TimeoutError):
                await ws.close()
