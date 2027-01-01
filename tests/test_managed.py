"""One disposable Linux CAPEv2 worker per slot on the C4 sandbox host."""

import asyncio
from contextlib import asynccontextmanager
from copy import deepcopy
import json
from pathlib import Path
import re
import socket
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import AsyncMock, MagicMock, patch

import yaml

import cape_snapshots
import cape_worker
from cape_report import ReportError
from cape_snapshots import SnapshotError
from cape_windows import cleanup_work
from cape_worker import decode_request
from cape_managed import analyse_managed, prepare
from catalog import catalog
from environments import CAPE, CONFIG, PROFILES, cape_environment, compose_env, encode_job
from jobs import Pool


MANAGED = dict(revision="dadfb44166a7e0b5019dc5df0172a3a517996907",
               control_cidr="192.168.119.0/30", result_port=2042, poll_ms=200,
               worker_cpus=2, worker_memory_mib=5120, scratch_mib=1024)
RUN = dict(duration=[120, 60, 300], network=["web", "offline"], package=["auto", "generic", "bash", "python"],
           arguments=["", "--version"], enforce_timeout=[True, False])
LINUX = next(p for p in PROFILES.values() if p.pool == "linux" and p.network == "web")
ENTRY = dict(id="c4-linux", label="C4 Linux", machine="c4linux", platform="linux", live=True, run=RUN,
             analysis_seconds=120, profile=LINUX.id)


def managed_config():
    config = deepcopy(CONFIG)
    config["cape"].update(workers=1, managed=deepcopy(MANAGED), environments=[deepcopy(ENTRY)])
    return config


WINDOWS_ENTRY = dict(id="c4-windows", label="C4 Windows", machine="win11", platform="windows", live=True,
                     run=dict(duration=[120], network=["web", "offline"]), analysis_seconds=120,
                     profile="windows-11-cape")
WINDOWS_SETTINGS = dict(duration=120, network="web", package="auto", arguments="", enforce_timeout=True,
                        procdump=False, vcpus=2, memory_mib=4096, resolution="1280x720")


def windows_managed_config():
    config = deepcopy(CONFIG)
    managed = deepcopy(MANAGED)
    managed["windows"] = {
        "license": {"key": "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE", "kms": "kms.example.test:1688", "activate": False},
        "images": {
            "server": {"path": "/app/windows/server.qcow2", "sha256": "a" * 64, "kind": "server",
                       "firmware": "uefi", "secure_boot": False, "tpm": False, "disk_gib": 64},
            "client": {"path": "/app/windows/client.qcow2", "sha256": "b" * 64, "kind": "client",
                       "firmware": "uefi", "secure_boot": True, "tpm": True, "disk_gib": 80},
        },
        "profiles": {
            "windows-server-2025-cape": {
                "label": "Windows Server 2025", "image": "server", "vcpus": [2], "memory_mib": [4096],
                "resolution": ["1280x720"], "duration": [120], "boot_timeout": 300, "network": "web",
            },
            "windows-11-cape": {
                "label": "Windows 11", "image": "client", "vcpus": [2], "memory_mib": [4096],
                "resolution": ["1280x720"], "duration": [120], "boot_timeout": 420, "network": "web",
            },
        },
    }
    config["cape"].update(workers=1, managed=managed, environments=[deepcopy(WINDOWS_ENTRY)])
    return config


def windows_profiles():
    return {
        name: SimpleNamespace(id=name, pool="windows-cape", image=row["image"], network=row["network"],
                              boot_timeout=row["boot_timeout"])
        for name, row in windows_managed_config()["cape"]["managed"]["windows"]["profiles"].items()
    }


class FakeSession:
    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        pass


def display_socket(work, name="display"):
    path = work / name
    path.parent.mkdir(parents=True, exist_ok=True)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    return server


class ManagedTests(TestCase):
    def test_managed_worker_config_enables_linux_and_windows_processing(self):
        import configparser

        root = Path(__file__).resolve().parents[1]
        config = configparser.ConfigParser()
        config.read(root / "cape_host" / "managed" / "processing.conf")
        self.assertEqual(config["behavior"]["enabled"], "yes")
        self.assertEqual(config["behavior"]["processtree"], "yes")
        self.assertEqual(config["behavior"]["summary"], "yes")
        self.assertEqual(config["strace"]["enabled"], "yes")
        self.assertEqual(config["strace"]["platform"], "linux")
        self.assertEqual(config["procmemory"]["enabled"], "no")

    def test_cape_managed_dockerfile_copies_worker_modules(self):
        root = Path(__file__).resolve().parents[1]
        dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
        match = re.search(
            r"^FROM\s+\S+\s+AS\s+cape-managed\s*$(.*?)(?=^FROM\s|\Z)",
            dockerfile,
            re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match)
        for module in (
            "catalog.py", "environments.py", "cape_report.py", "cape_live.py", "cape_worker.py",
            "egress.py", "cape_managed.py", "cape_network.py", "cape_windows.py", "windows_images.py",
            "cape_qmp.py", "cape_snapshots.py", "worker.py",
        ):
            with self.subTest(module=module):
                self.assertRegex(match.group(1), rf"src/{re.escape(module)}\b")
    def test_managed_overlay_isolated_and_no_persistent_analysis_volume(self):
        root = Path(__file__).resolve().parents[1]
        service = yaml.safe_load((root / "compose.cape-managed.yml").read_text())["services"]["cape"]
        self.assertEqual(service["build"]["target"], "cape-managed")
        self.assertEqual(set(service["devices"]), {"/dev/kvm:/dev/kvm:rw", "/dev/net/tun:/dev/net/tun:rw"})
        self.assertEqual(service["volumes"], ["./boot:/app/boot:ro", "./pcaps:/pcaps"])
        self.assertNotIn("ports", service)
        self.assertNotIn("privileged", service)
        self.assertNotEqual(service["network_mode"], "host")
        self.assertIn("/work:rw,noexec,nosuid,nodev", service["tmpfs"][0])

    def test_broker_requires_fully_resolved_settings(self):
        with patch.dict(CAPE, managed_config()["cape"]):
            job = Pool().submit("op", "program", "cape-submit", b"test", 1, ENTRY["id"])
            header, binary = encode_job(job).split(b"\n", 1)
            metadata = json.loads(header)
            self.assertEqual(metadata["settings"]["vcpus"], LINUX.vcpus[0])
            self.assertEqual(metadata["settings"]["network"], "web")
            self.assertFalse(metadata["settings"]["procdump"])
            del metadata["settings"]["duration"]
            with self.assertRaises(ValueError):
                decode_request(json.dumps(metadata).encode() + b"\n" + binary)

    def test_control_is_separate_from_guest_web_traffic(self):
        from cape_managed import vm_command, task_options
        from cape_network import firewall
        with patch.dict(CAPE, managed_config()["cape"]):
            entry = cape_environment("cape-submit", ENTRY["id"], dict(network="offline", package="bash",
                                     arguments="--version", enforce_timeout=False, duration=60, vcpus=2))
            options = task_options("sample.sh", entry, "c4live-example")
            self.assertEqual(options["timeout"], 60)
            self.assertEqual(options["options"], "arguments=--version,procdump=0")
            self.assertEqual(options["package"], "bash")
            self.assertFalse(options["enforce_timeout"])
            self.assertEqual(options["machine"], ENTRY["machine"])
            offline = vm_command(entry)
            self.assertEqual(offline[offline.index("-smp")+1], "2")
            self.assertIn("C4_CONTROL=192.168.119.2/30", offline[-1])
            self.assertNotIn("C4_GATEWAY", offline[-1])
            self.assertNotIn("user,", " ".join(offline))
            self.assertNotIn("filter-dump", " ".join(offline))
            entry["settings"]["network"] = "web"
            web = vm_command(entry)
            self.assertIn("C4_NETWORK=web", web[-1])
            self.assertIn("netdev=web", " ".join(web))
            self.assertIn("filter-dump", " ".join(web))
            self.assertNotIn("netdev=control,file", " ".join(web))
            blocked = ["169.254.0.0/16", "10.0.0.0/8"]
            rules = firewall(CONFIG["web"], blocked, MANAGED)
            self.assertIn("ip daddr 192.168.119.2 tcp dport 8000", rules)
            self.assertIn("ip daddr 192.168.119.1 tcp dport 2042", rules)
            self.assertIn("169.254.0.0/16", rules)
            self.assertIn("type filter hook forward priority filter; policy drop;", rules)

    def test_requires_a_local_compatible_guest_and_valid_control_link(self):
        config = managed_config()
        catalog(config)
        for change in ({"control_cidr": "1.1.1.0/30"}, {"control_cidr": "10.0.2.0/30"}, {"result_port": 22},
                       {"worker_memory_mib": 2048}, {"worker_cpus": 1}, {"revision": "main"}, {"poll_ms": 1}):
            test = deepcopy(config)
            test["cape"]["managed"].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                catalog(test)
        for change in ({"profile": "missing"}, {"live": False}, {"machine": "c4"}, {"platform": "windows"},
                       {"run": {"network": ["raw"]}}, {"run": {"memory": [True]}}, {"run": {"priority": [1]}},
                       {"run": {"duration": [60]}}, {"run": {"arguments": ["--version,raw=1"]}},
                       {"run": {"package": ["bash", "bash"]}}, {"run": {"package": ["arbitrary"]}},
                       {"run": {"enforce_timeout": [1]}}):
            test = deepcopy(config)
            test["cape"]["environments"][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                catalog(test)
        config["cape"]["api_url"] = "https://192.168.0.1/apiv2"
        with self.assertRaises(ValueError):
            catalog(config)

    def test_uses_configured_resource_limits_and_broker_options(self):
        config = managed_config()
        with patch("environments.CONFIG", config), patch.dict(CAPE, config["cape"]):
            env = compose_env()
            self.assertTrue(env["COMPOSE_FILE"].endswith(":compose.cape.yml:compose.cape-managed.yml"))
            self.assertEqual(env["CAPE_REVISION"], MANAGED["revision"])
            self.assertEqual(env["CAPE_WORKER_MEMORY_MIB"], MANAGED["worker_memory_mib"])
            chosen = dict(duration=60, package="bash", arguments="--version", network="offline",
                          vcpus=2, memory_mib=2048, resolution="1024x768", enforce_timeout=False,
                          procdump=False)
            job = Pool().submit("alice", "test.sh", "cape-submit", b"test", 1, ENTRY["id"], cape_settings=chosen)
            self.assertEqual(job.summary(1)["settings"], chosen)
            self.assertTrue(job.summary(1)["cape"]["managed"])
            self.assertEqual(job.summary(1)["network"], "offline")
            self.assertEqual(decode_request(encode_job(job)), ("test.sh", ENTRY | {"settings": chosen}, b"test"))
            for change in ({"profile": "windows"}, {"network": "bridge"}, {"duration": 66},
                           {"memory_mib": 102400}, {"vcpus": True}, {"resolution": "1x1"}):
                with self.assertRaises(ValueError):
                    cape_environment("cape-submit", ENTRY["id"], chosen | change)

    def test_offline_profile_never_grants_network(self):
        config = managed_config()
        row = next(row for row in config["profiles"] if row["id"] == LINUX.id)
        row["network"] = "offline"
        with self.assertRaises(ValueError):
            catalog(config)
        config["cape"]["environments"][0]["run"]["network"] = ["offline"]
        catalog(config)

    def test_windows_prepare_writes_platform_bridge_and_uses_windows_backend(self):
        config = windows_managed_config()
        entry = deepcopy(WINDOWS_ENTRY) | {"settings": dict(WINDOWS_SETTINGS)}
        with TemporaryDirectory() as temp:
            work = Path(temp)
            desktop = {"display": str(work / "windows-guest" / "display"), "ip": "192.168.119.2",
                       "capture_ip": "10.0.2.15", "http_ports": [80], "platform": "windows"}

            def fake_prepare_job(name, sample, entry_arg, verifier, *, work=Path("/work"), **kwargs):
                # Task 3 writes the QEMU command into vm.json; Task 4 must not overwrite it.
                (work / "vm.json").write_text('["qemu-system-x86_64"]')
                return desktop

            with (
                patch("cape_managed.WORK", work),
                patch.dict(CAPE, config["cape"]),
                patch("cape_managed.PROFILES", windows_profiles()),
                patch("cape_windows.verify_guest_images") as verify,
                patch("cape_windows.prepare_job", side_effect=fake_prepare_job) as prepare_job,
            ):
                prepare("sample.bin", b"payload", entry, "c4live-example")
            prepare_job.assert_called_once_with(
                "sample.bin", b"payload", entry, "c4live-example", work=work, snapshot=None,
            )
            self.assertFalse(verify.called)
            c4 = (work / "conf/c4.conf").read_text()
            self.assertIn("[win11]", c4)
            self.assertIn("platform = windows", c4)
            self.assertIn("ip = 192.168.119.2", c4)
            cuckoo = (work / "conf/cuckoo.conf").read_text()
            self.assertIn("ip = 192.168.119.1", cuckoo)
            self.assertIn("port = 2042", cuckoo)
            bridge = json.loads((work / "bridge.json").read_text())
            self.assertEqual(bridge["machines"]["win11"], desktop)
            self.assertEqual(bridge["machines"]["win11"]["platform"], "windows")
            self.assertEqual(bridge["machines"]["win11"]["display"], desktop["display"])
            self.assertEqual(bridge["machines"]["win11"]["ip"], desktop["ip"])
            self.assertEqual(bridge["machines"]["win11"]["capture_ip"], desktop["capture_ip"])
            self.assertEqual(bridge["machines"]["win11"]["http_ports"], [80])
            self.assertEqual((work / "vm.json").read_text(), '["qemu-system-x86_64"]')
            cleanup_work(work)
            self.assertTrue(work.is_dir())
            self.assertEqual(list(work.iterdir()), [])

    def test_windows_worker_starts_cleanup_and_verifies_images(self):
        config = windows_managed_config()
        events = []

        class Session(FakeSession):
            def ws_connect(self, *args, **kwargs):
                events.append("connect")

                class Channel(FakeSession):
                    pass

                return Channel()

        async def fake_run(channel, auth):
            events.append("run")

        with (
            patch("cape_worker.CONFIG", config),
            patch("cape_windows.cleanup_work", side_effect=lambda: events.append("cleanup")) as cleanup,
            patch("cape_snapshots.cleanup_staging",
                  side_effect=lambda: events.append("staging")) as cleanup_staging,
            patch("cape_windows.verify_guest_images", side_effect=lambda: events.append("verify")) as verify,
            patch("cape_worker.aiohttp.ClientSession", Session),
            patch("cape_worker.run", fake_run),
        ):
            asyncio.run(cape_worker.main())
        self.assertEqual(events, ["cleanup", "staging", "verify", "connect", "run"])
        cleanup.assert_called_once_with()
        cleanup_staging.assert_called_once_with()
        verify.assert_called_once_with()

        events.clear()
        with (
            patch("cape_worker.CONFIG", config),
            patch("cape_windows.cleanup_work", side_effect=lambda: events.append("cleanup")) as cleanup,
            patch("cape_snapshots.cleanup_staging",
                  side_effect=lambda: events.append("staging")) as cleanup_staging,
            patch("cape_windows.verify_guest_images", side_effect=ValueError("stale")) as verify,
            patch("cape_worker.aiohttp.ClientSession") as session,
            patch("cape_worker.run", fake_run),
        ):
            with self.assertRaises(ValueError):
                asyncio.run(cape_worker.main())
        self.assertEqual(events, ["cleanup", "staging"])
        session.assert_not_called()
        cleanup.assert_called_once_with()
        cleanup_staging.assert_called_once_with()
        verify.assert_called_once_with()

    def test_snapshot_store_mount_matches_worker_snapshot_root(self):
        root = Path(__file__).resolve().parents[1]
        loader = type("Loader", (yaml.SafeLoader,), {})
        loader.add_constructor("!override", lambda stream, node: stream.construct_sequence(node))
        stack = yaml.load((root / "compose.cape-windows.yml").read_text(encoding="utf-8"),
                          Loader=loader)
        cape = stack["services"]["cape"]
        self.assertEqual(str(cape_snapshots.SNAPSHOT_ROOT), "/vms")
        self.assertIn(f"./cape-vms:{cape_snapshots.SNAPSHOT_ROOT}", cape["volumes"])
        self.assertNotIn("volumes", stack["services"].get("web", {}))
        docs = (root / "docs" / "capev2.md").read_text(encoding="utf-8")
        for phrase in ("/vms/.build-", "orphan staging", "cleanup_staging"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, docs)

    def test_windows_worker_cleans_staging_and_preserves_snapshot_root(self):
        config = windows_managed_config()
        with TemporaryDirectory() as temp:
            root = Path(temp) / "vms"
            root.mkdir(mode=0o700)
            orphan = root / ".build-orphan"
            orphan.mkdir()
            (orphan / "disk.qcow2").write_bytes(b"partial")
            committed = root / ("a" * 64)
            committed.mkdir()
            (committed / "manifest.json").write_text("{}")
            events = []

            class Session(FakeSession):
                def ws_connect(self, *args, **kwargs):
                    events.append("connect")

                    class Channel(FakeSession):
                        pass

                    return Channel()

            async def fake_run(channel, auth):
                events.append("run")

            with (
                patch("cape_worker.CONFIG", config),
                patch.object(cape_snapshots, "SNAPSHOT_ROOT", root),
                patch("cape_windows.cleanup_work", side_effect=lambda: events.append("cleanup")),
                patch("cape_windows.verify_guest_images", side_effect=lambda: events.append("verify")),
                patch("cape_worker.aiohttp.ClientSession", Session),
                patch("cape_worker.run", fake_run),
            ):
                asyncio.run(cape_worker.main())

            self.assertFalse(orphan.exists())
            self.assertTrue(committed.is_dir())
            self.assertTrue((committed / "manifest.json").is_file())
            self.assertEqual(root.stat().st_mode & 0o777, 0o700)
            self.assertEqual(events, ["cleanup", "verify", "connect", "run"])

    def test_windows_analyse_starts_and_stops_swtpm_and_cleans_failed_job(self):
        config = windows_managed_config()
        for profile, tpm, started in (("windows-11-cape", True, 1), ("windows-server-2025-cape", False, 0)):
            with self.subTest(profile=profile), TemporaryDirectory() as temp:
                work = Path(temp)
                (work / "task").write_text("42")
                (work / "sockets" / "task-42").mkdir(parents=True)
                (work / "vm.json").write_text('["from-prepare-job"]')
                display = display_socket(work, "windows-guest/display")
                events = []
                swtpm_process = MagicMock()
                scheduler = SimpleNamespace(
                    returncode=1,
                    wait=AsyncMock(side_effect=ReportError("Managed CAPEv2 failed during analysis.")),
                )

                @asynccontextmanager
                async def fake_process(stage, *arguments):
                    events.append(("stage", stage))
                    yield scheduler if stage == "analysis" else None

                class Session(FakeSession):
                    pass

                live = SimpleNamespace(verifier="c4live-example", start=MagicMock(), stop=AsyncMock())
                entry = deepcopy(WINDOWS_ENTRY) | {"profile": profile, "settings": dict(WINDOWS_SETTINGS)}

                async def progress(*args):
                    pass

                try:
                    with (
                        patch("cape_managed.WORK", work),
                        patch.dict(CAPE, config["cape"]),
                        patch("cape_managed.cape_windows.ensure_snapshot",
                              AsyncMock(return_value=None)),
                        patch("cape_managed.prepare") as prepare_mock,
                        patch("cape_managed.cape_process", fake_process),
                        patch("cape_managed.aiohttp.ClientSession", Session),
                        patch("cape_managed.cape_windows.start_swtpm",
                              side_effect=lambda job_dir: events.append(("swtpm-start", job_dir)) or swtpm_process
                              ) as start_swtpm,
                        patch("cape_managed.cape_windows.stop_swtpm",
                              side_effect=lambda process: events.append(("swtpm-stop", process))) as stop_swtpm,
                        patch("cape_managed.cape_windows.cleanup_work",
                              side_effect=lambda: events.append(("cleanup",))) as cleanup_work_mock,
                    ):
                        with self.assertRaises(ReportError):
                            asyncio.run(analyse_managed("sample.bin", b"payload", entry, progress, live))
                finally:
                    display.close()

                prepare_mock.assert_called_once_with(
                    "sample.bin", b"payload", entry, "c4live-example", snapshot=None,
                )
                self.assertEqual(start_swtpm.call_count, started)
                if tpm:
                    start_swtpm.assert_called_once_with(work / "windows-guest")
                    stop_swtpm.assert_called_once_with(swtpm_process)
                    self.assertLess(events.index(("swtpm-start", work / "windows-guest")),
                                    events.index(("stage", "analysis")))
                    self.assertLess(events.index(("swtpm-start", work / "windows-guest")),
                                    events.index(("swtpm-stop", swtpm_process)))
                    self.assertLess(events.index(("swtpm-stop", swtpm_process)),
                                    events.index(("cleanup",)))
                else:
                    stop_swtpm.assert_not_called()
                cleanup_work_mock.assert_called_once_with()
                self.assertEqual(events[-1], ("cleanup",))
                self.assertEqual((work / "vm.json").read_text(), '["from-prepare-job"]')

    def test_windows_web_capture_is_retargeted_to_the_task_directory(self):
        config = windows_managed_config()
        with TemporaryDirectory() as temp:
            work = Path(temp)
            (work / "task").write_text("42")
            (work / "sockets" / "task-42").mkdir(parents=True)
            report = work / "storage" / "analyses" / "42" / "reports" / "report.json"
            report.parent.mkdir(parents=True)
            report.write_bytes(b'{"report": true}')
            (work / "windows-guest").mkdir()
            original = [
                "qemu-system-x86_64",
                "-object",
                f"filter-dump,id=pcap,netdev=web,file={work / 'windows-guest' / 'dump.pcap'}",
            ]
            (work / "vm.json").write_text(json.dumps(original))
            display = display_socket(work, "windows-guest/display")
            seen = []
            scheduler = SimpleNamespace(returncode=0, wait=AsyncMock(return_value=0))

            @asynccontextmanager
            async def fake_process(stage, *arguments):
                if stage == "analysis":
                    seen.append(json.loads((work / "vm.json").read_text()))
                yield scheduler if stage == "analysis" else None

            class Session(FakeSession):
                pass

            live = SimpleNamespace(verifier="c4live-example", start=MagicMock(), stop=AsyncMock())
            entry = deepcopy(WINDOWS_ENTRY) | {"profile": "windows-server-2025-cape",
                                               "settings": dict(WINDOWS_SETTINGS)}

            async def progress(*args):
                pass

            try:
                with (
                    patch("cape_managed.WORK", work),
                    patch.dict(CAPE, config["cape"]),
                    patch("cape_managed.cape_windows.ensure_snapshot",
                          AsyncMock(return_value=None)),
                    patch("cape_managed.prepare"),
                    patch("cape_managed.cape_process", fake_process),
                    patch("cape_managed.aiohttp.ClientSession", Session),
                    patch("cape_managed.load_report", return_value={"loaded": True}),
                    patch("cape_managed.cape_windows.start_swtpm"),
                    patch("cape_managed.cape_windows.stop_swtpm"),
                    patch("cape_managed.cape_windows.cleanup_work"),
                ):
                    asyncio.run(analyse_managed("sample.bin", b"payload", entry, progress, live))
            finally:
                display.close()

            self.assertEqual(len(seen), 1)
            self.assertIn(
                f"filter-dump,id=pcap,netdev=web,file={work / 'storage' / 'analyses' / '42' / 'dump.pcap'}",
                seen[0],
            )
            self.assertNotIn(f"file={work / 'windows-guest' / 'dump.pcap'}", " ".join(seen[0]))

    def test_windows_job_retains_pcap_outside_work_before_cleanup(self):
        config = windows_managed_config()
        with TemporaryDirectory() as temp:
            base = Path(temp)
            work, captures = base / "work", base / "pcaps"
            work.mkdir(); captures.mkdir()
            (work / "task").write_text("42")
            (work / "sockets" / "task-42").mkdir(parents=True)
            (work / "vm.json").write_text('["from-prepare-job"]')
            pcap = work / "storage" / "analyses" / "42" / "dump.pcap"
            pcap.parent.mkdir(parents=True)
            pcap.write_bytes(b"pcap-bytes")
            report = pcap.parent / "reports" / "report.json"
            report.parent.mkdir(parents=True)
            report.write_bytes(b'{"report": true}')
            display = display_socket(work, "windows-guest/display")
            events = []
            scheduler = SimpleNamespace(returncode=0, wait=AsyncMock(return_value=0))

            @asynccontextmanager
            async def fake_process(stage, *arguments):
                events.append(("stage", stage))
                yield scheduler if stage == "analysis" else None

            class Session(FakeSession):
                pass

            live = SimpleNamespace(verifier="c4live-example", start=MagicMock(), stop=AsyncMock())
            entry = deepcopy(WINDOWS_ENTRY) | {"profile": "windows-server-2025-cape",
                                               "settings": dict(WINDOWS_SETTINGS)}

            async def progress(*args):
                pass

            try:
                with (
                    patch("cape_managed.WORK", work),
                    patch("cape_managed.CAPTURE_DIR", captures),
                    patch.dict(CAPE, config["cape"]),
                    patch("cape_managed.cape_windows.ensure_snapshot",
                          AsyncMock(return_value=None)),
                    patch("cape_managed.prepare"),
                    patch("cape_managed.cape_process", fake_process),
                    patch("cape_managed.aiohttp.ClientSession", Session),
                    patch("cape_managed.load_report", return_value={"loaded": True}),
                    patch("cape_managed.cape_windows.start_swtpm"),
                    patch("cape_managed.cape_windows.stop_swtpm"),
                    patch("cape_managed.cape_windows.cleanup_work",
                          side_effect=lambda: events.append(("cleanup",))) as cleanup_work_mock,
                ):
                    result = asyncio.run(analyse_managed("sample.bin", b"payload", entry, progress, live))
            finally:
                display.close()

            cleanup_work_mock.assert_called_once_with()
            self.assertTrue(result["capture"].endswith(".pcap"))
            self.assertEqual((captures / result["capture"]).read_bytes(), b"pcap-bytes")
            self.assertIn(("stage", "analysis"), events)
            self.assertEqual(events[-1], ("cleanup",))

    def test_windows_analyse_reads_report_before_cleanup(self):
        config = windows_managed_config()
        with TemporaryDirectory() as temp:
            work = Path(temp)
            (work / "task").write_text("42")
            (work / "vm.json").write_text('["from-prepare-job"]')
            (work / "sockets" / "task-42").mkdir(parents=True)
            report = work / "storage" / "analyses" / "42" / "reports" / "report.json"
            report.parent.mkdir(parents=True)
            report.write_bytes(b'{"report": true}')
            display = display_socket(work, "windows-guest/display")
            events = []
            scheduler = SimpleNamespace(returncode=0, wait=AsyncMock(return_value=0))

            @asynccontextmanager
            async def fake_process(stage, *arguments):
                events.append(("stage", stage))
                yield scheduler if stage == "analysis" else None

            class Session(FakeSession):
                pass

            def fake_load(data, **kwargs):
                events.append(("report", data))
                return {"loaded": True}

            live = SimpleNamespace(verifier="c4live-example", start=MagicMock(), stop=AsyncMock())
            entry = deepcopy(WINDOWS_ENTRY) | {"profile": "windows-server-2025-cape",
                                               "settings": dict(WINDOWS_SETTINGS)}

            async def progress(*args):
                pass

            try:
                with (
                    patch("cape_managed.WORK", work),
                    patch.dict(CAPE, config["cape"]),
                    patch("cape_managed.cape_windows.ensure_snapshot",
                          AsyncMock(return_value=None)),
                    patch("cape_managed.prepare"),
                    patch("cape_managed.cape_process", fake_process),
                    patch("cape_managed.aiohttp.ClientSession", Session),
                    patch("cape_managed.load_report", side_effect=fake_load),
                    patch("cape_managed.cape_windows.start_swtpm") as start_swtpm,
                    patch("cape_managed.cape_windows.stop_swtpm") as stop_swtpm,
                    patch("cape_managed.cape_windows.cleanup_work",
                          side_effect=lambda: events.append(("cleanup",))) as cleanup_work_mock,
                ):
                    result = asyncio.run(analyse_managed("sample.bin", b"payload", entry, progress, live))
            finally:
                display.close()

            self.assertEqual(result, {"loaded": True})
            self.assertIn(("report", b'{"report": true}'), events)
            self.assertLess(events.index(("report", b'{"report": true}')), events.index(("cleanup",)))
            cleanup_work_mock.assert_called_once_with()
            start_swtpm.assert_not_called()
            stop_swtpm.assert_not_called()

    def test_windows_analyse_waits_for_windows_display_socket(self):
        config = windows_managed_config()
        with TemporaryDirectory() as temp:
            work = Path(temp)
            (work / "task").write_text("42")
            (work / "vm.json").write_text('["from-prepare-job"]')
            (work / "sockets" / "task-42").mkdir(parents=True)
            report = work / "storage" / "analyses" / "42" / "reports" / "report.json"
            report.parent.mkdir(parents=True)
            report.write_bytes(b'{"report": true}')
            events = []
            servers = []
            scheduler = SimpleNamespace(returncode=None, wait=AsyncMock(return_value=0))
            sleeps = 0

            async def fake_sleep(delay):
                nonlocal sleeps
                sleeps += 1
                if sleeps > 2:
                    raise AssertionError("Windows analysis waited on the wrong display socket.")
                servers.append(display_socket(work, "windows-guest/display"))

            @asynccontextmanager
            async def fake_process(stage, *arguments):
                events.append(("stage", stage))
                yield scheduler if stage == "analysis" else None

            class Session(FakeSession):
                pass

            live = SimpleNamespace(verifier="c4live-example", start=MagicMock(), stop=AsyncMock())
            entry = deepcopy(WINDOWS_ENTRY) | {"profile": "windows-server-2025-cape",
                                               "settings": dict(WINDOWS_SETTINGS)}

            async def progress(task, phase):
                events.append(("progress", phase))
                if phase == "running":
                    scheduler.returncode = 0

            try:
                with (
                    patch("cape_managed.WORK", work),
                    patch.dict(CAPE, config["cape"]),
                    patch("cape_managed.cape_windows.ensure_snapshot",
                          AsyncMock(return_value=None)),
                    patch("cape_managed.prepare"),
                    patch("cape_managed.cape_process", fake_process),
                    patch("cape_managed.aiohttp.ClientSession", Session),
                    patch("cape_managed.asyncio.sleep", fake_sleep),
                    patch("cape_managed.load_report", return_value={"loaded": True}),
                    patch("cape_managed.cape_windows.start_swtpm"),
                    patch("cape_managed.cape_windows.stop_swtpm"),
                    patch("cape_managed.cape_windows.cleanup_work"),
                ):
                    result = asyncio.run(analyse_managed("sample.bin", b"payload", entry, progress, live))
            finally:
                for server in servers:
                    server.close()

            self.assertEqual(result, {"loaded": True})
            self.assertEqual(sleeps, 1)
            self.assertLess(events.index(("stage", "analysis")), events.index(("progress", "running")))
            self.assertFalse((work / "display").exists())

    def test_windows_job_reports_preparing_before_submit_and_passes_snapshot_key(self):
        config = windows_managed_config()
        key = "a" * 64
        with TemporaryDirectory() as temp:
            work = Path(temp)
            (work / "task").write_text("42")
            (work / "vm.json").write_text('["from-prepare-job"]')
            (work / "sockets" / "task-42").mkdir(parents=True)
            report = work / "storage" / "analyses" / "42" / "reports" / "report.json"
            report.parent.mkdir(parents=True)
            report.write_bytes(b'{"report": true}')
            display = display_socket(work, "windows-guest/display")
            bridge = display_socket(work, "sockets/task-42/stream.sock")
            events = []
            seen = {}
            scheduler = SimpleNamespace(returncode=0, wait=AsyncMock(return_value=0))
            settings = {name: value for name, value in WINDOWS_SETTINGS.items() if name != "network"}
            entry = deepcopy(WINDOWS_ENTRY) | {
                "profile": "windows-server-2025-cape",
                "settings": settings,
            }

            async def fake_ensure(entry_arg, settings_arg, *, progress=None, **kwargs):
                seen["ensure_entry"] = entry_arg
                seen["ensure_settings"] = settings_arg
                await progress(None, "preparing")
                events.append(("progress", None, "preparing"))
                return key

            def fake_prepare(name, sample, entry_arg, verifier, *, snapshot=None):
                seen["prepare_entry"] = entry_arg
                seen["prepare_snapshot"] = snapshot
                events.append(("prepare", snapshot))

            @asynccontextmanager
            async def fake_process(stage, *arguments):
                events.append(("stage", stage))
                yield scheduler if stage == "analysis" else None

            class Session(FakeSession):
                pass

            live = SimpleNamespace(verifier="c4live-example", start=MagicMock(), stop=AsyncMock())

            async def progress(task, phase):
                events.append(("worker-progress", task, phase))

            try:
                with (
                    patch("cape_managed.WORK", work),
                    patch.dict(CAPE, config["cape"]),
                    patch("cape_managed.PROFILES", windows_profiles()),
                    patch("cape_managed.cape_windows.ensure_snapshot",
                          AsyncMock(side_effect=fake_ensure)) as ensure_snapshot,
                    patch("cape_managed.prepare", side_effect=fake_prepare) as prepare,
                    patch("cape_managed.cape_process", fake_process),
                    patch("cape_managed.aiohttp.ClientSession", Session),
                    patch("cape_managed.load_report", return_value={"loaded": True}),
                    patch("cape_managed.cape_windows.start_swtpm"),
                    patch("cape_managed.cape_windows.stop_swtpm"),
                    patch("cape_managed.cape_windows.cleanup_work"),
                ):
                    result = asyncio.run(
                        analyse_managed("sample.bin", b"payload", entry, progress, live)
                    )
            finally:
                display.close()
                bridge.close()

        self.assertEqual(result, {"loaded": True})
        self.assertEqual(seen["ensure_settings"]["network"], "web")
        self.assertEqual(seen["ensure_entry"]["settings"]["network"], "web")
        self.assertEqual(seen["prepare_entry"]["settings"]["network"], "web")
        self.assertEqual(seen["prepare_snapshot"], key)
        ensure_snapshot.assert_awaited_once()
        prepare.assert_called_once()
        self.assertLess(events.index(("progress", None, "preparing")),
                        events.index(("stage", "submission")))
        self.assertLess(events.index(("prepare", key)), events.index(("stage", "submission")))
        progress_events = [event for event in events if event[0] == "worker-progress"]
        self.assertEqual(progress_events[:2], [("worker-progress", None, "preparing"),
                                              ("worker-progress", 42, "pending")])

    def test_windows_job_uses_cold_boot_when_snapshot_store_unavailable(self):
        config = windows_managed_config()
        entry = deepcopy(WINDOWS_ENTRY) | {
            "profile": "windows-server-2025-cape",
            "settings": dict(WINDOWS_SETTINGS),
        }
        events = []

        async def progress(task, phase):
            events.append(("progress", task, phase))

        live = SimpleNamespace(verifier="c4live-example", start=MagicMock(), stop=AsyncMock())
        with TemporaryDirectory() as temp:
            work = Path(temp)
            with (
                patch("cape_managed.WORK", work),
                patch.dict(CAPE, config["cape"]),
                patch("cape_managed.PROFILES", windows_profiles()),
                patch("cape_managed.cape_windows.ensure_snapshot",
                      AsyncMock(return_value=None)) as ensure_snapshot,
                patch("cape_managed.prepare", side_effect=ReportError("cold boot")) as prepare,
                patch("cape_managed.cape_windows.cleanup_work") as cleanup,
            ):
                with self.assertRaises(ReportError):
                    asyncio.run(
                        analyse_managed("sample.bin", b"payload", entry, progress, live)
                    )
        ensure_snapshot.assert_awaited_once()
        self.assertIs(ensure_snapshot.await_args.kwargs["progress"], progress)
        prepare.assert_called_once_with(
            "sample.bin", b"payload", entry, "c4live-example", snapshot=None,
        )
        self.assertEqual(events, [])
        cleanup.assert_called_once_with()

    def test_windows_snapshot_build_failure_fails_before_task_submission(self):
        config = windows_managed_config()
        entry = deepcopy(WINDOWS_ENTRY) | {
            "profile": "windows-server-2025-cape",
            "settings": dict(WINDOWS_SETTINGS),
        }
        events = []

        async def failing_ensure(*args, **kwargs):
            raise SnapshotError("Windows snapshot build failed.")

        async def progress(task, phase):
            events.append(("progress", task, phase))

        @asynccontextmanager
        async def fake_process(stage, *arguments):
            events.append(("stage", stage))
            yield None

        live = SimpleNamespace(verifier="c4live-example", start=MagicMock(), stop=AsyncMock())
        with TemporaryDirectory() as temp:
            work = Path(temp)
            with (
                patch("cape_managed.WORK", work),
                patch.dict(CAPE, config["cape"]),
                patch("cape_managed.PROFILES", windows_profiles()),
                patch("cape_managed.cape_windows.ensure_snapshot",
                      AsyncMock(side_effect=failing_ensure)),
                patch("cape_managed.prepare") as prepare,
                patch("cape_managed.cape_process", fake_process),
                patch("cape_managed.cape_windows.cleanup_work") as cleanup,
            ):
                with self.assertRaises(SnapshotError):
                    asyncio.run(
                        analyse_managed("sample.bin", b"payload", entry, progress, live)
                    )
        prepare.assert_not_called()
        self.assertEqual(events, [])
        cleanup.assert_called_once_with()

    def test_windows_snapshot_restore_failure_invalidates_key(self):
        config = windows_managed_config()
        entry = deepcopy(WINDOWS_ENTRY) | {
            "profile": "windows-server-2025-cape",
            "settings": dict(WINDOWS_SETTINGS),
        }
        key = "b" * 64

        for case, scheduler, make_display in (
            ("scheduler exits before display", SimpleNamespace(
                returncode=1, wait=AsyncMock(side_effect=ReportError("scheduler failed")),
            ), False),
            ("bridge socket never appears", SimpleNamespace(
                returncode=None, wait=AsyncMock(return_value=0),
            ), True),
        ):
            with self.subTest(case=case), TemporaryDirectory() as temp:
                work = Path(temp)
                (work / "task").write_text("42")
                (work / "sockets" / "task-42").mkdir(parents=True)
                (work / "vm.json").write_text('["from-prepare-job"]')
                display = display_socket(work, "windows-guest/display") if make_display else None
                events = []

                @asynccontextmanager
                async def fake_process(stage, *arguments):
                    events.append(("stage", stage))
                    yield scheduler if stage == "analysis" else None

                live = SimpleNamespace(verifier="c4live-example", start=MagicMock(), stop=AsyncMock())

                async def progress(task, phase):
                    events.append(("progress", task, phase))

                try:
                    with (
                        patch("cape_managed.WORK", work),
                        patch.dict(CAPE, config["cape"]),
                        patch("cape_managed.PROFILES", windows_profiles()),
                        patch("cape_managed.cape_windows.ensure_snapshot",
                              AsyncMock(return_value=key)),
                        patch("cape_managed.prepare"),
                        patch("cape_managed.cape_process", fake_process),
                        patch("cape_managed.asyncio.sleep", AsyncMock()),
                        patch("cape_managed.cape_snapshots.invalidate_snapshot") as invalidate,
                        patch("cape_managed.cape_windows.cleanup_work") as cleanup,
                    ):
                        with self.assertRaisesRegex(SnapshotError, "restore failed"):
                            asyncio.run(
                                analyse_managed("sample.bin", b"payload", entry, progress, live)
                            )
                finally:
                    if display is not None:
                        display.close()

                invalidate.assert_called_once_with(key, cape_snapshots.SNAPSHOT_ROOT)
                cleanup.assert_called_once_with()
                self.assertNotIn(("progress", 42, "completed"), events)

    def test_cancellation_during_snapshot_preparation_cleans_work(self):
        config = windows_managed_config()
        entry = deepcopy(WINDOWS_ENTRY) | {
            "profile": "windows-server-2025-cape",
            "settings": dict(WINDOWS_SETTINGS),
        }
        started = asyncio.Event()

        async def hanging_ensure(*args, **kwargs):
            started.set()
            await asyncio.sleep(3600)

        async def progress(task, phase):
            pass

        live = SimpleNamespace(verifier="c4live-example", start=MagicMock(), stop=AsyncMock())
        with TemporaryDirectory() as temp:
            work = Path(temp)
            with (
                patch("cape_managed.WORK", work),
                patch.dict(CAPE, config["cape"]),
                patch("cape_managed.PROFILES", windows_profiles()),
                patch("cape_managed.cape_windows.ensure_snapshot",
                      AsyncMock(side_effect=hanging_ensure)),
                patch("cape_managed.prepare") as prepare,
                patch("cape_managed.cape_windows.cleanup_work") as cleanup,
            ):
                async def scenario():
                    task = asyncio.create_task(
                        analyse_managed("sample.bin", b"payload", entry, progress, live)
                    )
                    await asyncio.wait_for(started.wait(), 3)
                    task.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await task

                asyncio.run(scenario())
        prepare.assert_not_called()
        cleanup.assert_called_once_with()

    def test_worker_extends_timeout_for_windows_snapshot_preparation_budget(self):
        config = windows_managed_config()
        windows_environment = deepcopy(WINDOWS_ENTRY) | {"settings": dict(WINDOWS_SETTINGS)}
        linux_environment = deepcopy(ENTRY) | {"settings": dict(
            duration=120, network="web", package="auto", arguments="", enforce_timeout=True,
            procdump=False, vcpus=2, memory_mib=2048, resolution="1280x720",
        )}

        class FakeTimeout:
            def __init__(self, delay, *args, **kwargs):
                self.delay = delay

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

        class Channel:
            def __init__(self):
                self.sent = []

            async def send_json(self, data):
                self.sent.append(data)

            async def send_str(self, data):
                self.sent.append(data)

        seen = []

        def fake_timeout(delay, *args, **kwargs):
            seen.append(delay)
            return FakeTimeout(delay, *args, **kwargs)

        with (
            patch.dict(CAPE, config["cape"]),
            patch("cape_worker.asyncio.timeout", side_effect=fake_timeout),
            patch("cape_managed.analyse_managed", AsyncMock(return_value={"loaded": True})),
        ):
            for environment in (windows_environment, linux_environment):
                with self.subTest(platform=environment["platform"]):
                    seen.clear()
                    channel = Channel()
                    with patch("cape_worker.decode_request",
                               return_value=("sample.bin", environment, b"payload")):
                        asyncio.run(cape_worker.process(channel, b"", None, None))
                    expected = CAPE["deadline_seconds"]
                    if environment["platform"] == "windows":
                        expected += config["cape"]["managed"]["windows"]["profiles"][
                            "windows-11-cape"]["boot_timeout"]
                    self.assertEqual(seen, [expected])
                    self.assertTrue(channel.sent)
                    self.assertIn('"report"', channel.sent[-1])
