"""Control a QEMU process through its QMP Unix socket."""

import asyncio
from contextlib import suppress
import inspect
import json
from pathlib import Path


class QMPError(ValueError):
    """QEMU rejected a QMP command, failed to migrate, or timed out."""


def incoming_uri(path):
    """Return the QEMU migration file URI for a saved VM-state file."""
    path = Path(path)
    text = str(path)
    if (not path.is_absolute() or any(character in text for character in (",", "\0", "\r", "\n"))
            or any(ord(character) < 0x20 or ord(character) == 0x7F for character in text)):
        raise QMPError("Invalid QMP migration state path.")
    return f"file:{text}"


async def _close_writer(writer):
    if writer is None:
        return
    writer.close()
    with suppress(Exception):
        result = writer.wait_closed()
        if inspect.isawaitable(result):
            await result


class QMP:
    """An async QMP client connected to QEMU's Unix-domain control socket."""

    def __init__(self, socket_path, *, timeout=30.0, migration_timeout=600.0, poll=0.25):
        self.socket_path = Path(socket_path)
        self.timeout = timeout
        self.migration_timeout = migration_timeout
        self.poll = poll
        self._reader = None
        self._writer = None

    async def __aenter__(self):
        try:
            async with asyncio.timeout(self.timeout):
                self._reader, self._writer = await asyncio.open_unix_connection(
                    str(self.socket_path)
                )
                greeting = await self._read_message()
        except QMPError:
            await self.close()
            raise
        except (OSError, TimeoutError) as error:
            await self.close()
            raise QMPError("Could not connect to the QMP socket.") from error
        if not isinstance(greeting, dict) or "QMP" not in greeting:
            await self.close()
            raise QMPError("Invalid QMP greeting.")
        return self

    async def __aexit__(self, *exc):
        await self.close()
        return False

    async def close(self):
        writer = self._writer
        self._reader = None
        self._writer = None
        await _close_writer(writer)

    async def _read_message(self):
        line = await self._reader.readline()
        if not line:
            raise QMPError("QMP connection closed.")
        try:
            message = json.loads(line)
        except ValueError as error:
            raise QMPError("Invalid QMP response.") from error
        if not isinstance(message, dict):
            raise QMPError("Invalid QMP response.")
        return message

    async def _read_response(self):
        while True:
            message = await self._read_message()
            if "event" in message and "return" not in message and "error" not in message:
                continue
            if "error" in message:
                error = message["error"]
                detail = error.get("desc") if isinstance(error, dict) else None
                raise QMPError(detail or "QMP command failed.")
            if "return" in message:
                result = message["return"]
                if result is None:
                    return {}
                if isinstance(result, dict):
                    return result
                return {"value": result}
            raise QMPError("Invalid QMP response.")

    async def execute(self, command, arguments=None):
        if not isinstance(command, str) or not command:
            raise QMPError("Invalid QMP command.")
        if arguments is not None and not isinstance(arguments, dict):
            raise QMPError("Invalid QMP arguments.")
        if self._reader is None or self._writer is None:
            raise QMPError("QMP is not connected.")
        payload = {"execute": command}
        if arguments is not None:
            payload["arguments"] = arguments
        try:
            async with asyncio.timeout(self.timeout):
                self._writer.write((json.dumps(payload) + "\n").encode("utf-8"))
                await self._writer.drain()
                return await self._read_response()
        except QMPError:
            raise
        except TimeoutError as error:
            raise QMPError("QMP command timed out.") from error
        except (OSError, ConnectionError, asyncio.IncompleteReadError) as error:
            raise QMPError("QMP connection failed.") from error

    async def save_state(self, state_file):
        uri = incoming_uri(state_file)
        await self.execute("qmp_capabilities")
        # Save while running: a stopped source restores paused on the target,
        # which leaves the guest frozen and unreachable by the CAPE agent.
        await self.execute("migrate", {"uri": uri})
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self.migration_timeout
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise QMPError("QMP migration timed out.")
            try:
                async with asyncio.timeout(remaining):
                    status = await self.execute("query-migrate")
            except TimeoutError as error:
                raise QMPError("QMP migration timed out.") from error
            except QMPError as error:
                if "timed out" in str(error):
                    raise QMPError("QMP migration timed out.") from error
                raise
            state = status.get("status") if isinstance(status, dict) else None
            if state == "completed":
                return
            if state in ("failed", "cancelled"):
                detail = status.get("error-desc") or status.get("error")
                if detail:
                    raise QMPError(f"QMP migration failed: {detail}")
                raise QMPError("QMP migration failed.")
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise QMPError("QMP migration timed out.")
            await asyncio.sleep(min(self.poll, remaining))

    async def quit(self):
        writer = self._writer
        if writer is None:
            return
        try:
            async with asyncio.timeout(self.timeout):
                writer.write((json.dumps({"execute": "quit"}) + "\n").encode("utf-8"))
                await writer.drain()
                await self._read_response()
        except (QMPError, OSError, ConnectionError, TimeoutError):
            pass
        finally:
            await self.close()
