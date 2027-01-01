import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from cape_qmp import QMP, QMPError, incoming_uri


GREETING = {
    "QMP": {
        "version": {"qemu": {"major": 9, "minor": 2, "micro": 0}, "package": ""},
        "capabilities": [],
    }
}


class CapeQmpTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)

    def run_async(self, coroutine):
        return asyncio.run(coroutine)

    def test_save_state_capabilities_stop_migrate_polls_completion_and_quit(self):
        async def scenario():
            socket_path = self.base / "q.sock"
            state_file = self.base / "state.bin"
            commands = []

            async def handle(reader, writer):
                writer.write((json.dumps(GREETING) + "\n").encode())
                await writer.drain()
                polls = 0
                while line := await reader.readline():
                    request = json.loads(line)
                    command = request["execute"]
                    commands.append((command, request.get("arguments")))
                    if command == "query-migrate":
                        polls += 1
                        result = {"status": "active"} if polls == 1 else {"status": "completed"}
                        response = {"return": result}
                    else:
                        response = {"return": {}}
                    writer.write((json.dumps(response) + "\n").encode())
                    await writer.drain()
                writer.close()
                await writer.wait_closed()

            server = await asyncio.start_unix_server(handle, path=str(socket_path))
            async with server:
                async with QMP(socket_path, poll=0.01) as qmp:
                    await qmp.save_state(state_file)
                    await qmp.quit()

            self.assertEqual(
                commands,
                [
                    ("qmp_capabilities", None),
                    ("stop", None),
                    ("migrate", {"uri": incoming_uri(state_file)}),
                    ("query-migrate", None),
                    ("query-migrate", None),
                    ("quit", None),
                ],
            )

        self.run_async(scenario())

    def test_command_and_migration_timeouts_raise_qmp_error(self):
        async def command_timeout():
            socket_path = self.base / "block.sock"

            async def handle(reader, writer):
                try:
                    writer.write((json.dumps(GREETING) + "\n").encode())
                    await writer.drain()
                    if await reader.readline():
                        await asyncio.sleep(0.2)
                finally:
                    writer.close()
                    await writer.wait_closed()

            server = await asyncio.start_unix_server(handle, path=str(socket_path))
            async with server:
                async with QMP(socket_path, timeout=0.05) as qmp:
                    with self.assertRaises(QMPError):
                        await qmp.execute("query-status")

        async def migration_timeout():
            socket_path = self.base / "active.sock"

            async def handle(reader, writer):
                writer.write((json.dumps(GREETING) + "\n").encode())
                await writer.drain()
                while line := await reader.readline():
                    request = json.loads(line)
                    if request["execute"] == "query-migrate":
                        response = {"return": {"status": "active"}}
                    else:
                        response = {"return": {}}
                    writer.write((json.dumps(response) + "\n").encode())
                    await writer.drain()
                writer.close()
                await writer.wait_closed()

            server = await asyncio.start_unix_server(handle, path=str(socket_path))
            async with server:
                async with QMP(socket_path, poll=0.01, migration_timeout=0.05) as qmp:
                    with self.assertRaises(QMPError):
                        await qmp.save_state(self.base / "state.bin")

        self.run_async(command_timeout())
        self.run_async(migration_timeout())

    def test_error_and_failed_migration_responses_raise_qmp_error(self):
        async def scenario():
            socket_path = self.base / "error.sock"
            mode = {"value": "error"}

            async def handle(reader, writer):
                writer.write((json.dumps(GREETING) + "\n").encode())
                await writer.drain()
                while line := await reader.readline():
                    request = json.loads(line)
                    command = request["execute"]
                    if command == "query-migrate":
                        response = {
                            "return": {"status": "failed", "error-desc": "disk full"}
                        }
                    elif mode["value"] == "error":
                        response = {
                            "error": {"class": "GenericError", "desc": "command failed"}
                        }
                    else:
                        response = {"return": {}}
                    writer.write((json.dumps(response) + "\n").encode())
                    await writer.drain()
                writer.close()
                await writer.wait_closed()

            server = await asyncio.start_unix_server(handle, path=str(socket_path))
            async with server:
                async with QMP(socket_path, poll=0.01) as qmp:
                    with self.assertRaises(QMPError):
                        await qmp.execute("query-status")
                    mode["value"] = "ok"
                    with self.assertRaisesRegex(QMPError, "disk full"):
                        await qmp.save_state(self.base / "state.bin")

        self.run_async(scenario())

    def test_incoming_uri_is_a_safe_file_uri(self):
        uri = incoming_uri(Path("/vms/0123456789abcdef/state.bin"))
        self.assertEqual(uri, "file:/vms/0123456789abcdef/state.bin")
        self.assertNotIn("exec:", uri)
        self.assertNotIn("\n", uri)
        for invalid in (
            Path("relative/state.bin"),
            Path("/vms/a,b/state.bin"),
            Path("/vms/a\nb/state.bin"),
            Path("/vms/a\0b/state.bin"),
        ):
            with self.subTest(path=invalid), self.assertRaises(QMPError):
                incoming_uri(invalid)


if __name__ == "__main__":
    unittest.main()
