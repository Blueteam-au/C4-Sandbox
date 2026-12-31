"""Exercise the CAPE host companion with task-local files and a disposable Unix display."""

import asyncio
from hashlib import sha256
import io
import json
from pathlib import Path
from socket import inet_aton
import struct
from tempfile import TemporaryDirectory
import unittest

import aiohttp
import dpkt

from cape_host.evidence import Evidence, WindowsEvidence

GUEST = "192.0.2.5"
HOST = "192.0.2.1"


def capture():
    output = io.BytesIO()
    writer = dpkt.pcap.Writer(output)

    def packet(transport, reverse=False):
        src, dst = (HOST, GUEST) if reverse else (GUEST, HOST)
        protocol = 6 if isinstance(transport, dpkt.tcp.TCP) else 17
        ip = dpkt.ip.IP(src=inet_aton(src), dst=inet_aton(dst), p=protocol, data=transport)
        writer.writepkt(dpkt.ethernet.Ethernet(type=0x800, data=ip, src=b"a"*6, dst=b"b"*6))

    query = dpkt.dns.DNS(qd=[dpkt.dns.DNS.Q(name="fixture.test")])
    packet(dpkt.udp.UDP(sport=50200, dport=53, data=bytes(query)))
    query.qd[0].type = dpkt.dns.DNS_AAAA
    packet(dpkt.udp.UDP(sport=50201, dport=53, data=bytes(query)))
    packet(dpkt.tcp.TCP(sport=50201, dport=8088, flags=dpkt.tcp.TH_SYN))
    request = b"GET /hello?private=1 HTTP/1.1\r\nHost: fixture.test:8088\r\nCookie: private\r\n\r\n"
    packet(dpkt.tcp.TCP(sport=50201, dport=8088, flags=dpkt.tcp.TH_ACK, data=request))
    packet(dpkt.tcp.TCP(sport=8088, dport=50201, flags=dpkt.tcp.TH_ACK,
                        data=b"HTTP/1.1 200 OK\r\n\r\nprivate"), True)
    packet(dpkt.tcp.TCP(sport=50202, dport=4444, flags=dpkt.tcp.TH_ACK, data=request))
    return output.getvalue()


def bson_document(document):
    body = b"".join(bson_element(key, value) for key, value in document.items())
    return struct.pack("<i", len(body) + 5) + body + b"\0"


def bson_element(key, value):
    name = key.encode() + b"\0"
    if isinstance(value, bool):
        return b"\x08" + name + (b"\x01" if value else b"\x00")
    if isinstance(value, int):
        if -(2**31) <= value < 2**31:
            return b"\x10" + name + struct.pack("<i", value)
        return b"\x12" + name + struct.pack("<q", value)
    if isinstance(value, float):
        return b"\x01" + name + struct.pack("<d", value)
    if isinstance(value, str):
        raw = value.encode() + b"\0"
        return b"\x02" + name + struct.pack("<i", len(raw)) + raw
    if value is None:
        return b"\x0a" + name
    if isinstance(value, (list, tuple)):
        return b"\x04" + name + bson_document({str(i): item for i, item in enumerate(value)})
    if isinstance(value, dict):
        return b"\x03" + name + bson_document(value)
    if isinstance(value, bytes):
        return b"\x05" + name + struct.pack("<i", len(value)) + b"\x00" + value
    raise TypeError(f"Unsupported BSON test value: {type(value).__name__}")


class WindowsEvidenceTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(TemporaryDirectory())
        self.directory = Path(folder)
        (self.directory / "logs").mkdir()
        self.log = self.directory / "logs/1.bson"
        self.source = WindowsEvidence(self.directory, GUEST, [8088])
        self.addCleanup(self.source.close)

    def test_windows_evidence_projects_bson_process_file_and_network_calls(self):
        info_process = bson_document({
            "type": "info", "I": 1, "name": "__process__", "category": "process",
            "args": [["ProcessIdentifier", "p"], ["ParentProcessIdentifier", "p"], ["ModulePath", "s"]],
        })
        call_process = bson_document({
            "I": 1, "args": [4242, 100, "C:\\Windows\\System32\\sample.exe"],
        })
        info_file = bson_document({
            "type": "info", "I": 2, "name": "CreateFileW", "category": "filesystem",
            "args": [["FileName", "s"], ["CommandLine", "s"]],
        })
        call_file = bson_document({
            "I": 2, "args": ["C:\\Sandbox\\drop.txt", "private-command-line"],
        })
        info_network = bson_document({
            "type": "info", "I": 3, "name": "Connect", "category": "network",
            "args": [["IpAddress", "s"], ["HostName", "s"]],
        })
        call_network = bson_document({
            "I": 3, "args": ["203.0.113.5", "fixture.test"],
        })
        info_registry = bson_document({
            "type": "info", "I": 4, "name": "RegSetValueEx", "category": "registry",
            "args": [["FullName", "s"], ["Data", "s"]],
        })
        call_registry = bson_document({
            "I": 4, "args": ["HKCU\\Software\\Fixture", "private-registry-data"],
        })
        self.log.write_bytes(info_process + call_process + info_file + call_file
                             + info_network + call_network + info_registry + call_registry)
        rows = self.source.poll()
        self.assertFalse(self.source.gap)
        self.assertEqual([(r["kind"], r["group"], r["call"], r["target"]) for r in rows], [
            ("process", "start", "Process", "C:\\Windows\\System32\\sample.exe"),
            ("file", "api", "CreateFileW", "C:\\Sandbox\\drop.txt"),
            ("network", "connect", "Connect", "fixture.test"),
        ])
        self.assertEqual((rows[0]["pid"], rows[0]["parent"]), (4242, 100))
        self.assertEqual(rows[1]["pid"], 1)
        self.assertEqual(rows[2]["pid"], 1)
        self.assertNotIn("private", json.dumps(rows))

        with self.log.open("ab") as stream:
            stream.write(bson_document({"I": 2, "args": ["C:\\Sandbox\\second.txt", "another-secret"]}))
        tail = self.source.poll()
        self.assertEqual([(r["kind"], r["group"], r["call"], r["target"]) for r in tail],
                         [("file", "api", "CreateFileW", "C:\\Sandbox\\second.txt")])
        self.assertFalse(self.source.poll())

    def test_windows_evidence_handles_partial_malformed_and_protobuf(self):
        info = bson_document({
            "type": "info", "I": 1, "name": "CreateFileW", "category": "filesystem",
            "args": [["FileName", "s"]],
        })
        call = bson_document({"I": 1, "args": ["C:\\Sandbox\\partial.txt"]})
        self.log.write_bytes(info)
        self.assertFalse(self.source.poll())
        with self.log.open("ab") as stream:
            stream.write(call[:len(call) // 2])
        self.assertFalse(self.source.poll())
        self.assertFalse(self.source.gap)
        with self.log.open("ab") as stream:
            stream.write(call[len(call) // 2:])
        rows = self.source.poll()
        self.assertEqual([r["target"] for r in rows], ["C:\\Sandbox\\partial.txt"])

        with self.log.open("ab") as stream:
            stream.write(struct.pack("<I", 100000))
        self.assertFalse(self.source.poll())
        self.assertTrue(self.source.gap)

        self.source.gap = False
        protobuf = self.directory / "logs/2.protobuf"
        protobuf.write_bytes(b"\x0a\x08fixture!")
        self.assertEqual(self.source.poll(), [])
        self.assertTrue(self.source.gap)

        (self.directory / "dump.pcap").write_bytes(capture())
        rows = self.source.poll()
        self.assertFalse(self.source.backlog)
        self.assertEqual([r["target"] for r in rows if r["group"] == "dns"],
                         ["fixture.test", "fixture.test"])
        self.assertEqual([r["target"] for r in rows if r["group"] == "tcp"], ["192.0.2.1:8088"])
        self.assertEqual(len([r for r in rows if r["group"] == "http"]), 2)

    def test_windows_platform_bridge_validation_and_c4live(self):
        import importlib.util
        import sys
        import time
        from types import SimpleNamespace
        from unittest.mock import patch

        from cape_host.server import validate

        directory = self.directory / "analyses/1"
        directory.mkdir(parents=True)
        machine = {"ip": GUEST, "display": "/run/guest-1.sock", "http_ports": [80]}
        config = {"owner_id": 1, "socket_dir": "/run/bridge", "max_events": 128, "poll_ms": 100,
                  "machines": {"vm1": machine | {"platform": "windows"}}}
        binding = {"task_id": 1, "machine": "vm1", "ip": GUEST, "owner_id": 1, "timeout": 30,
                   "custom": "c4live-" + "f" * 64, "directory": str(directory)}
        validate(config, binding)
        validate(config | {"machines": {"vm1": machine}}, binding)
        config["machines"]["vm1"]["platform"] = "mac"
        with self.assertRaises(ValueError):
            validate(config, binding)

        root = Path(__file__).resolve().parents[1]
        folder = Path(self.enterContext(TemporaryDirectory(dir="/tmp")))
        task_directory = folder / "storage/analyses/27"
        task_directory.mkdir(parents=True)
        (task_directory / "binary").write_bytes(b"test")
        spec = importlib.util.spec_from_file_location("c4live", root / "cape_host/c4live.py")
        module = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, {"lib.cuckoo.common.abstracts": SimpleNamespace(Auxiliary=object),
                                      "lib.cuckoo.common.constants": SimpleNamespace(CUCKOO_ROOT=str(folder))}):
            spec.loader.exec_module(module)
        config_path = folder / "config.json"
        config_path.write_text(json.dumps({
            "socket_dir": str(folder), "max_events": 128, "poll_ms": 100, "owner_id": 5,
            "machines": {"test": {"display": str(folder / "vnc"), "ip": GUEST,
                                  "http_ports": [], "platform": "windows"}},
        }))
        aux = module.C4Live()
        aux.options = SimpleNamespace(interpreter=sys.executable, root=str(root), config=str(config_path))
        aux.task = SimpleNamespace(id=27, category="file", custom=None, user_id=5, timeout=30)
        aux.machine = SimpleNamespace(label="test", platform="windows", ip=GUEST)
        aux.start()
        self.assertIsNone(aux.process)
        aux.task.custom = "c4live-" + "b" * 64
        socket = folder / "task-27/stream.sock"
        try:
            aux.start()
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline and not socket.is_socket():
                time.sleep(.02)
            self.assertTrue(socket.is_socket())
        finally:
            aux.stop()
        self.assertFalse(socket.exists())


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        folder = self.enterContext(TemporaryDirectory())
        self.directory = Path(folder)
        (self.directory / "logs").mkdir()
        self.trace = self.directory / "logs/.c4_trace_pending"
        self.source = Evidence(self.directory, GUEST, [8088])
        self.addCleanup(self.source.close)

    def test_ambiguous_display_mappings_are_rejected(self):
        from cape_host.server import validate

        directory = self.directory / "analyses/1"
        directory.mkdir(parents=True)
        machine = {"ip": GUEST, "display": "/run/guest-1.sock", "http_ports": [80]}
        config = {"owner_id": 1, "socket_dir": "/run/bridge", "max_events": 128, "poll_ms": 100,
                  "machines": {"vm1": machine}}
        binding = {"task_id": 1, "machine": "vm1", "ip": GUEST, "owner_id": 1, "timeout": 30,
                   "custom": "c4live-" + "f" * 64, "directory": str(directory)}
        for change in ({"ip": HOST}, {"display": "/run/guest-2.sock"}):
            config["machines"]["vm2"] = machine | change
            with self.assertRaises(ValueError):
                validate(config, binding)

    def test_live_trace_uses_only_named_file_metadata_and_handles_chunk_boundaries(self):
        self.trace.write_text('21 01:00:01.100000 execve("/bin/example", ["private"], 0) = 0\n'
                              '21 01:00:01.200000 openat(AT_FDCWD, "/tmp/example", O_WRONLY|O_CREAT, 0600) = 4\n'
                              '21 01:00:01.300000 write(4, "private"')
        rows = self.source.poll()
        self.assertEqual([(r["kind"], r["target"]) for r in rows],
                         [("process", "/bin/example"), ("file", "/tmp/example")])
        with self.trace.open("a") as f:
            f.write(', 7) = 7\n21 01:00:01.400000 close(4) = 0\n'
                    '21 01:00:01.400000 read(4, "private", 7) = 7\n'
                    '21 01:00:01.500000 clone(child_stack=NULL <unfinished ...>\n'
                    '21 01:00:01.600000 <... clone resumed>) = 22\n'
                    '22 01:00:02.000000 execve("/bin/cp", ["private"], 0) = 0\n'
                    '22 01:00:02.100000 connect(3, {sa_family=AF_INET, sin_port=htons(8088), '
                    'sin_addr=inet_addr("192.0.2.1")}, 16) = -1 EINPROGRESS (Operation now in progress)\n'
                    '22 01:00:02.200000 +++ exited with 0 +++\n')
        self.trace.rename(self.directory / "logs/strace.log")
        tail = self.source.poll()
        self.assertEqual([r["group"] for r in tail], ["write", "fork", "start", "connect", "exit"])
        self.assertEqual(tail[1]["child"], 22)
        self.assertEqual(tail[3]["target"], "192.0.2.1:8088")
        self.assertNotIn("private", json.dumps(rows + tail))
        self.assertFalse(self.source.poll())

    def test_unrelated_uploads_and_symlinks_are_never_followed(self):
        data = '2 00:01:03.000000 execve("/bin/private", [], 0) = 0\n'
        other = self.directory / "logs/.tmp_upload_other"
        other.write_text(data)
        self.trace.symlink_to(other)
        self.assertFalse(self.source.poll())
        self.assertTrue(self.source.gap)

    def test_packet_headers_only_and_completed_artifacts(self):
        raw = capture()
        pcap = self.directory / "dump.pcap"
        pcap.write_bytes(raw[:31])
        self.assertFalse(self.source.poll())
        with pcap.open("ab") as out:
            out.write(raw[31:])
        data = {"path": "files/" + "a" * 64, "filepath": "/tmp/saved.txt", "metadata": "private"}
        (self.directory / "files.json").write_text(json.dumps(data) + "\n")
        rows = self.source.poll()
        self.assertNotIn("private", json.dumps(rows))
        self.assertEqual([r["target"] for r in rows if r["group"] == "artifact"], ["saved.txt"])
        self.assertEqual([(r["target"], r["call"]) for r in rows if r["group"] == "dns"],
                         [("fixture.test", "DNS A"), ("fixture.test", "DNS AAAA")])
        self.assertEqual([r["target"] for r in rows if r["group"] == "tcp"], ["192.0.2.1:8088"])
        http = [r for r in rows if r["group"] == "http"]
        self.assertEqual(len(http), 2)
        self.assertEqual(http[0]["target"], "fixture.test:8088/hello")
        self.assertEqual(http[1]["http_status"], 200)
        self.assertFalse(self.source.poll())

    def test_oversized_and_incomplete_data_is_bounded(self):
        self.trace.write_bytes(b"x" * 20000 + b'\n3 10:12:13.123000 unlink("ok") = 0\n')
        (self.directory / "dump.pcap").write_bytes(b"bad!" * 60)
        (self.directory / "files.json").write_text("not-json\n")
        self.assertEqual([r["target"] for r in self.source.poll()], ["ok"])
        self.assertTrue(self.source.gap)

    def test_do_not_interpret_an_argument_as_an_executable(self):
        self.trace.write_text('21 01:00:01.100000 execveat(3, "", ["private"], [], AT_EMPTY_PATH) = 0\n'
                              '21 01:00:01.200000 execve(NULL, ["private"], []) = 0\n')
        self.assertFalse(self.source.poll())

    def test_burst_catches_up_without_waiting_a_poll_interval_per_block(self):
        self.trace.write_text('21 01:00:01.100000 getpid() = 21\n' * 2500)
        self.assertEqual(self.source.poll(), [])
        self.assertTrue(self.source.backlog)
        self.assertEqual(self.source.poll(), [])
        self.assertFalse(self.source.backlog)

class BridgeLifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        import sys

        from cape_host.server import validate

        directory = Path(self.enterContext(TemporaryDirectory(dir="/tmp")))
        self.task = directory / "analyses/19"
        (self.task / "logs").mkdir(parents=True)
        (self.task / "binary").write_bytes(b"controlled input")
        self.proof = "f" * 64
        self.display = directory / "vm.sock"
        self.socket = directory / "task-19/stream.sock"
        self.config = {"socket_dir": str(directory), "max_events": 2048, "poll_ms": 50,
                       "owner_id": 9, "machines": {"bench": {"display": str(self.display), "ip": GUEST,
                                                             "http_ports": [8088]}}}
        self.binding = {"task_id": 19, "ip": GUEST, "custom": "c4live-" + sha256(self.proof.encode()).hexdigest(),
                        "machine": "bench", "owner_id": 9, "directory": str(self.task), "timeout": 100}
        for change in (dict(machine="different"), dict(ip=HOST), dict(owner_id=10), dict(custom="c4live-unknown"),
                       dict(directory="/tmp/another/20"), dict(task_id="19")):
            with self.assertRaises(ValueError):
                validate(self.config, self.binding | change)
        self.received = asyncio.Queue()

        async def display(reader, writer):
            try:
                writer.write(b"RFB 003.008\n")
                await writer.drain()
                while block := await reader.read(1024):
                    await self.received.put(block)
            finally:
                writer.close()
                await self.received.put(None)

        server = await asyncio.start_unix_server(display, self.display)
        self.addCleanup(server.close)
        path = directory / "config.json"
        path.write_text(json.dumps(self.config))
        self.process = await asyncio.create_subprocess_exec(sys.executable, "-m", "cape_host.server", str(path),
                                                           stdin=asyncio.subprocess.PIPE)
        self.addAsyncCleanup(self.stop)
        self.process.stdin.write((json.dumps(self.binding) + "\n").encode())
        await self.process.stdin.drain()
        async with asyncio.timeout(5):
            while not self.socket.is_socket() and self.process.returncode is None:
                await asyncio.sleep(.02)
        self.assertTrue(self.socket.is_socket())
        self.client = aiohttp.ClientSession(connector=aiohttp.UnixConnector(path=str(self.socket)))
        self.addAsyncCleanup(self.client.close)

    async def stop(self):
        self.process.stdin.close()
        await asyncio.wait_for(self.process.wait(), 3)

    async def test_proof_single_controller_and_task_end_release_the_display(self):
        endpoint = "http://localhost/apiv2/c4/live/19/"
        headers = {"Authorization": "Bearer " + self.proof}
        for url, auth in [(endpoint, {}), (endpoint, {"Authorization": "Bearer " + "e" * 64}),
                          (endpoint.replace("19", "20"), headers), (endpoint, headers | {"Origin": "https://local"})]:
            with self.assertRaises(aiohttp.WSServerHandshakeError) as denied:
                await self.client.ws_connect(url, headers=auth)
            self.assertIn(denied.exception.status, (403, 404))
        async with self.client.ws_connect(endpoint, headers=headers) as client:
            hello = await client.receive_json(timeout=2)
            self.assertEqual(hello, {"machine": "bench", "task_id": 19,
                                     "sha256": sha256(b"controlled input").hexdigest()})
            with self.assertRaises(aiohttp.WSServerHandshakeError) as busy:
                await self.client.ws_connect(endpoint, headers=headers)
            self.assertEqual(busy.exception.status, 409)
            await client.send_str("attach:0011223344556677")
            tag = bytes.fromhex("0011223344556677")
            self.assertEqual(await client.receive_bytes(timeout=2), tag + b"RFB 003.008\n")
            await client.send_bytes(b"old-tag-prevent")
            await client.send_bytes(tag + b"mouse")
            self.assertEqual(await asyncio.wait_for(self.received.get(), 2), b"mouse")
            log = self.task / "logs/.c4_trace_foo"
            log.write_text('88 12:02:02.000000 execve("/bin/example", ["private"], 0) = 0\n')
            row = (await client.receive_json(timeout=2))["events"][0]
            self.assertEqual(row["target"], "/bin/example")
            self.assertIn("ms", row)
            await self.stop()
            self.assertEqual(self.process.returncode, 0)
            self.assertFalse(self.socket.exists())
            self.assertFalse(self.socket.parent.exists())
            self.assertIsNone(await asyncio.wait_for(self.received.get(), 2))
            await client.receive(timeout=2)
            self.assertTrue(client.closed)

class AuxiliaryTests(unittest.TestCase):
    def test_cape_hook_creates_only_live_file_leases_and_stops_between_tasks(self):
        import importlib.util
        import sys
        import time
        from types import SimpleNamespace
        from unittest.mock import patch

        root = Path(__file__).resolve().parents[1]
        folder = Path(self.enterContext(TemporaryDirectory(dir="/tmp")))
        directory = folder / "storage/analyses/27"
        directory.mkdir(parents=True)
        (directory / "binary").write_bytes(b"test")
        spec = importlib.util.spec_from_file_location("c4live", root / "cape_host/c4live.py")
        module = importlib.util.module_from_spec(spec)
        # Supply the two upstream imports to run the real module as a CAPE host would.
        with patch.dict(sys.modules, {"lib.cuckoo.common.abstracts": SimpleNamespace(Auxiliary=object),
                                      "lib.cuckoo.common.constants": SimpleNamespace(CUCKOO_ROOT=str(folder))}):
            spec.loader.exec_module(module)
        config = folder / "config.json"
        config.write_text(json.dumps({"socket_dir": str(folder), "max_events": 128, "poll_ms": 100, "owner_id": 5,
                                      "machines": {"test": {"display": str(folder/"vnc"), "ip": GUEST, "http_ports": []}}}))
        aux = module.C4Live()
        aux.options = SimpleNamespace(interpreter=sys.executable, root=str(root), config=str(config))
        aux.task = SimpleNamespace(id=27, category="file", custom=None, user_id=5, timeout=30)
        aux.machine = SimpleNamespace(label="test", platform="linux", ip=GUEST)
        aux.start()
        aux.stop()
        socket = folder / "task-27/stream.sock"
        self.assertFalse(socket.exists())
        aux.task.custom = "c4live-" + "b"*64
        try:
            aux.start()
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline and not socket.is_socket():
                time.sleep(.02)
            self.assertTrue(socket.is_socket())
        finally:
            aux.stop()
        self.assertFalse(socket.exists())
