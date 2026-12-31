import asyncio
from copy import deepcopy
from dataclasses import asdict, replace
from functools import partial
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from aiohttp import web, WSServerHandshakeError
from aiohttp.test_utils import AioHTTPTestCase, TestClient, TestServer

from catalog import catalog, check_windows, unique_fields, uses_local_windows
from environments import CONFIG, DEFAULT_PROFILE, REVISION, MAX_FILE, PROFILES, compose_env, decode_job, encode_job, resolve
from jobs import Pool, Rejected
from web import Service
import worker


WINDOWS = "windows-server-2025"
UBUNTU = "ubuntu-24.04"
CUSTOM = dict(vcpus=2, memory_mib=2048, resolution="1600x900", duration=120)


def windows_config():
    config = deepcopy(CONFIG)
    config["cape"] = {
        "workers": 1, "api_url": "", "deadline_seconds": 900, "poll_seconds": 5,
        "report_mib": 16,
        "managed": {
            "revision": "dadfb44166a7e0b5019dc5df0172a3a517996907",
            "control_cidr": "192.168.119.0/30", "result_port": 2042, "poll_ms": 200,
            "worker_cpus": 4, "worker_memory_mib": 12288, "scratch_mib": 1024,
            "windows": {
                "license": {"key": "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE",
                            "kms": "kms.example.test:1688", "activate": False},
                "images": {
                    "server-2025": {"path": "/app/windows/server-2025.qcow2",
                                    "sha256": "a" * 64, "kind": "server", "firmware": "uefi",
                                    "secure_boot": False, "tpm": False, "disk_gib": 64},
                    "client-11": {"path": "/app/windows/client-11.qcow2",
                                  "sha256": "b" * 64, "kind": "client", "firmware": "uefi",
                                  "secure_boot": True, "tpm": True, "disk_gib": 80},
                },
                "profiles": {
                    "windows-server-2025-cape": {"label": "Windows Server 2025", "image": "server-2025",
                        "vcpus": [2, 4], "memory_mib": [4096, 8192], "resolution": ["1280x720"],
                        "duration": [120, 60, 300, 600], "boot_timeout": 300, "network": "web"},
                    "windows-11-cape": {"label": "Windows 11", "image": "client-11",
                        "vcpus": [2, 4], "memory_mib": [4096, 8192], "resolution": ["1280x720"],
                        "duration": [120, 60, 300, 600], "boot_timeout": 420, "network": "offline"},
                },
            },
        },
        "environments": [
            {"id": "cape-windows-server", "label": "Windows Server 2025", "machine": "c4winsrv",
             "platform": "windows", "profile": "windows-server-2025-cape", "live": True,
             "analysis_seconds": 120,
             "run": {"duration": [120, 60, 300, 600], "package": ["auto", "generic", "exe", "dll"],
                     "arguments": ["", "--version"], "enforce_timeout": [True, False],
                     "network": ["web", "offline"]}},
            {"id": "cape-windows-11", "label": "Windows 11", "machine": "c4win11",
             "platform": "windows", "profile": "windows-11-cape", "live": True,
             "analysis_seconds": 120,
             "run": {"duration": [120, 60, 300, 600], "package": ["auto", "exe"],
                     "arguments": [""], "enforce_timeout": [True], "network": ["offline"]}},
        ],
    }
    return config


class ProfileTests(unittest.TestCase):
    def test_compose_remembers_the_selected_config_file_and_detects_drift(self):
        command = [sys.executable, str(Path(__file__).resolve().parents[1] / "src/environments.py")]
        with TemporaryDirectory() as directory:
            selected = Path(directory) / "analysis lab.json"
            config = deepcopy(CONFIG)
            config["cape"]["workers"] = 2
            selected.write_text(json.dumps(config))
            env = dict(os.environ, C4_ENVIRONMENTS_FILE=str(selected))
            output = subprocess.check_output(command, env=env, text=True)
            runtime = dict(line.split("=", 1) for line in output.splitlines())
            self.assertEqual(runtime["C4_ENVIRONMENTS_FILE"], f"'{selected.resolve()}'")
            self.assertEqual(runtime["CAPE_WORKERS"], "2")
            env["C4_EXPECTED_REVISION"] = runtime["CONFIG_REVISION"]
            subprocess.run([*command, "--check"], env=env, check=True)
            config["cape"]["workers"] = 0
            selected.write_text(json.dumps(config))
            stale = subprocess.run([*command, "--check"], env=env, capture_output=True, text=True)
            self.assertNotEqual(stale.returncode, 0)
            self.assertIn("Regenerate the Compose settings", stale.stderr)

    def test_only_selected_pools_and_transports_are_started(self):
        config = deepcopy(CONFIG)
        config["windows"].update(deployment="test", role_arn="arn:aws:iam::123456789012:role/fixture",
                                 subnet="subnet-0123456789abcdef0", security_group="sg-0123456789abcdef0")
        for image in config["windows"]["images"].values():
            image["ami"] = "ami-0123456789abcdef0"
        for linux, windows, network, expected in [
            (1, 0, "offline", ["compose.linux.yml"]),
            (2, 0, "web", ["compose.linux.yml", "compose.web.yml"]),
            (0, 1, "web", ["compose.windows.yml"]),
            (1, 2, "web", ["compose.linux.yml", "compose.web.yml", "compose.windows.yml"]),
        ]:
            config["linux"]["workers"] = linux
            config["windows"]["workers"] = windows
            config["default_profile"] = UBUNTU if linux else WINDOWS
            for row in config["profiles"]:
                row["network"] = network
            with patch("environments.CONFIG", config), patch("environments.PROFILES", catalog(config)):
                env = compose_env()
            self.assertEqual(env["COMPOSE_FILE"].split(":"), ["compose.yml", *expected])
            self.assertEqual((env["WORKERS"], env["WINDOWS_WORKERS"]), (linux, windows))
        config["windows"]["workers"] = config["linux"]["workers"] = 0
        with self.assertRaisesRegex(ValueError, "default profile"):
            catalog(config)

    def test_only_selected_pools_and_transports_are_started_with_local_windows(self):
        config = windows_config()
        with patch("environments.CONFIG", config):
            env = compose_env()
        self.assertIn("compose.cape-windows.yml", env["COMPOSE_FILE"].split(":"))
        self.assertIn("compose.cape-managed.yml", env["COMPOSE_FILE"].split(":"))
        without = deepcopy(config)
        del without["cape"]["managed"]["windows"]
        without["cape"]["environments"] = [row for row in without["cape"]["environments"]
                                           if row["platform"] != "windows"]
        with patch("environments.CONFIG", without):
            env = compose_env()
        self.assertNotIn("compose.cape-windows.yml", env["COMPOSE_FILE"].split(":"))

    def test_custom_catalog_applies_new_choices_and_web_settings(self):
        config = deepcopy(CONFIG)
        config["linux"].update(hostname="review", guest_cidr="172.23.4.0/24", modes=["inspect"])
        config["web"].update(tcp_ports=[443], dns=["9.9.9.9"])
        config["hardware"]["compact"] = dict(vcpus=[1], memory_mib=[1280],
                                              resolution=["1024x768"], duration=[45, 120])
        config["profiles"].append(dict(id="review", label="Review", pool="linux",
                                       image=UBUNTU, hardware="compact", network="web"))
        config["default_profile"] = "review"
        profiles = catalog(config)
        with patch("environments.PROFILES", profiles), patch.object(worker, "CONFIG", config):
            profile, settings = resolve("review", "inspect", {})
            self.assertEqual(profile.connectivity, "Public HTTPS and DNS")
            self.assertEqual((settings.duration, settings.memory_mib), (45, 1280))
            cmd = worker.command(Path("/tmp/vm"), "ramdisk", profile, settings)
            self.assertIn("C4_HOST=review", cmd[-1])
            self.assertIn("C4_ADDRESS=172.23.4.15/24", cmd[-1])
            self.assertIn("C4_DNS=9.9.9.9", cmd[-1])
            with self.assertRaises(ValueError):
                resolve("review", "run", {})
            with self.assertRaises(ValueError):
                resolve("review", "inspect", {"duration": 300})

    def test_offline_command_has_no_interface_gateway_or_resolver(self):
        profile, settings = resolve(UBUNTU, "inspect", {})
        cmd = worker.command(Path("/tmp/vm"), "ramdisk", replace(profile, network="offline"), settings)
        self.assertEqual(cmd[cmd.index("-nic") + 1], "none")
        self.assertIn("C4_NETWORK=offline", cmd[-1])
        self.assertNotRegex(cmd[-1], "C4_DNS|C4_GATEWAY|C4_ADDRESS")

    def test_malformed_catalog_fails_closed(self):
        for section, changes in [
            ("web", dict(tcp_ports=[22])), ("web", dict(tcp_ports=[443, 443])),
            ("web", dict(dns=["169.254.169.254"])), ("web", dict(dns=["10.0.0.2"])),
            ("web", dict(blocked_cidrs=[CONFIG["web"]["dns"][0] + "/32"])),
            ("web", dict(blocked_hosts="bad")), ("linux", dict(guest_cidr="192.0.2.0/24")),
            ("linux", dict(worker_memory_mib=2048)), ("linux", dict(worker_cpus=1)),
            ("linux", dict(hostname="extra arguments")), ("linux", dict(workers=False)),
            ("windows", dict(collector_port=3389)), ("windows", dict(modes=["inspect", "run"])),
            ("windows", dict(deployment_tag="C4SandboxLease")), ("windows", dict(deployment_tag="")),
            ("limits", dict(upload_mib=9)), ("limits", dict(unknown=1)),
            ("windows", dict(vpc_cidr="192.0.2.0/24")), ("windows", dict(workers=9)),
        ]:
            config = deepcopy(CONFIG)
            config[section].update(changes)
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                catalog(config)
        config = deepcopy(CONFIG)
        config["profiles"].append(config["profiles"][0])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            catalog(config)
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            json.loads('{"dns":[],"dns":[]}', object_pairs_hook=unique_fields)
        with self.assertRaisesRegex(ValueError, "dedicated role"):
            check_windows(CONFIG["windows"] | dict(workers=1, role_arn=""), resolved=True)

    def test_pool_fifo_and_separate_deadlines(self):
        pool = Pool()
        first = pool.submit("one", "a", "inspect", b"a", 1, WINDOWS)
        second = pool.submit("two", "b", "run", b"b", 2, UBUNTU, **CUSTOM)
        third = pool.submit("three", "c", "shell", b"c", 3)
        with self.assertRaises(Rejected) as duplicate:
            pool.submit("one", "d", "inspect", b"d", 4)
        self.assertEqual(duplicate.exception.status, 409)
        self.assertIs(pool.claim(5, "linux"), second)
        self.assertIs(pool.claim(6, "linux"), third)
        self.assertIsNone(pool.claim(7, "linux"))
        self.assertIs(pool.claim(8, "windows"), first)
        self.assertIsNone(pool.claim(9, "windows"))
        self.assertEqual(first.remaining(9), 599)
        second.ready(10)
        self.assertEqual(second.remaining(12), 118)
        pool.expire(130)
        self.assertEqual((first.status, second.status, third.status), ("booting", "expired", "failed"))
        self.assertEqual(second.summary(200)["settings"], CUSTOM)

    def test_worker_uses_fixed_image_and_settings(self):
        payload = b"\x00\nbinary\n\xff"
        job = Pool().submit("user", "data", "inspect", payload, 0, UBUNTU, **CUSTOM)
        header = encode_job(job)
        profile, vm, mode, body = decode_job(header, "linux")
        self.assertEqual((profile.id, asdict(vm), mode, body), (UBUNTU, CUSTOM, "inspect", payload))
        cmd = worker.command(Path("/tmp/vm"), "/tmp/vm/ramdisk", profile, vm)
        self.assertEqual(cmd[cmd.index("-kernel") + 1], "boot/ubuntu-24.04/kernel")
        self.assertEqual(cmd[cmd.index("-smp") + 1], "2")
        self.assertEqual(cmd[cmd.index("-m") + 1], "2048")
        self.assertIn("user,model=virtio-net-pci", cmd[cmd.index("-nic") + 1])
        self.assertIn("VGA,xres=1600,yres=900", cmd)
        self.assertIn("C4_DISPLAY=1600x900", cmd[-1])
        with self.assertRaises(ValueError):
            decode_job(header, "windows")

    def test_workers_reject_malformed_or_wrong_pool_messages(self):
        packet = dict(version=1, revision=REVISION, mode="inspect", profile=DEFAULT_PROFILE, settings=CUSTOM)
        for changes in [
            dict(revision="wrong"), dict(version=2), dict(version=True), dict(profile="../image"), dict(mode=[]),
            dict(settings={}), dict(settings=CUSTOM | dict(duration=2.0)),
            dict(settings=CUSTOM | dict(vcpus=True)), dict(settings=CUSTOM | dict(vcpus="02")),
            dict(settings=CUSTOM | dict(memory_mib=8192)), dict(settings=CUSTOM | dict(extra=True)),
            dict(settings=CUSTOM | dict(resolution="1024x768,foo")), dict(kernel="x")
        ]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                decode_job(json.dumps(packet | changes).encode() + b"\nx", "linux")
        for payload in (b"", b"inspect\nfile", b"{}\n", b"x" * 1025 + b"\ny", b"{}\n" + bytes(MAX_FILE + 1)):
            with self.assertRaises(ValueError):
                decode_job(payload, "linux")
        with self.assertRaises(ValueError):
            resolve(WINDOWS, "shell", {})
        for profile in PROFILES.values():
            for name, choices in profile.describe()["choices"].items():
                for choice in choices:
                    _, settings = resolve(profile.id, "inspect", {name: str(choice)})
                    self.assertEqual(asdict(settings)[name], choice)


class ProfileApiTests(AioHTTPTestCase):
    async def get_application(self):
        self.service = Service("https://sandbox.test", windows=True)
        return self.service.app()

    def user(self, owner="test"):
        return {"X-C4-Subject": owner, "Origin": "https://sandbox.test"}

    async def submit(self, owner, profile):
        result = await self.client.post("/api/sessions?mode=inspect&name=sample&profile=" + profile,
                                        headers=self.user(owner), data=b"hello")
        self.assertEqual(result.status, 201)
        return "/api/sessions/" + (await result.json())["id"]

    async def test_advertise_only_enabled_and_validate_parameters(self):
        self.service.sockets.pop("windows")
        data = await (await self.client.get("/api/sessions", headers=self.user())).json()
        self.assertEqual(data["config_revision"], REVISION)
        self.assertEqual(data["retention"], CONFIG["limits"]["retention"])
        self.assertEqual(data["retained_reports"], CONFIG["limits"]["retained_reports"])
        stale = await self.client.post("/api/sessions?mode=inspect&name=example",
                                       headers=self.user() | {"X-C4-Environment": "old"}, data=b"fixture")
        self.assertEqual(stale.status, 409)
        self.assertEqual([p["id"] for p in data["profiles"]], [p.id for p in PROFILES.values() if p.pool == "linux"])
        self.assertEqual(list(data["pools"]), ["linux"])
        for suffix in ["profile=" + WINDOWS, "profile=missing", "profile=", "vcpus=0",
                       "vcpus=1&vcpus=2", "duration=999", "memory_mib=1024", "image=test",
                       "resolution=1024x768%20extra", "mode=shell"]:
            r = await self.client.post("/api/sessions?mode=inspect&name=x&" + suffix,
                                       headers=self.user(), data=b"hello")
            self.assertEqual(r.status, 400, suffix)
        self.assertFalse(self.service.pool.jobs)

    async def test_older_worker_catalog_cannot_claim_a_job(self):
        broker = web.Application()
        broker.router.add_get("/linux", self.service.register)
        async with TestClient(TestServer(broker)) as workers:
            with self.assertRaises(WSServerHandshakeError) as rejected:
                await workers.ws_connect("/linux?revision=old")
            self.assertEqual(rejected.exception.status, 409)
            self.assertFalse(self.service.slots)

    async def test_mixed_worker_capacity_position_and_private_reports(self):
        broker = web.Application()
        broker.router.add_get("/linux", self.service.register)
        broker.router.add_get("/windows", partial(self.service.register, pool="windows"))
        async with TestClient(TestServer(broker)) as workers:
            win = await workers.ws_connect("/windows?revision=" + REVISION)
            linux = await workers.ws_connect("/linux?revision=" + REVISION)
            a = await self.submit("a", WINDOWS)
            b = await self.submit("b", UBUNTU + "&vcpus=2&memory_mib=2048&resolution=1600x900&duration=120")
            c = await self.submit("c", DEFAULT_PROFILE)
            for owner, path, expected in [("a", a, 1), ("b", b, 1), ("c", c, 2)]:
                request = await self.client.get(path, headers=self.user(owner))
                self.assertEqual((await request.json())["position"], expected)
            await asyncio.gather(*(self.service.assign(slot) for slot in self.service.slots))
            self.assertEqual(decode_job(await win.receive_bytes(), "windows")[0].id, WINDOWS)
            self.assertEqual(decode_job(await linux.receive_bytes(), "linux")[0].id, UBUNTU)
            data = await (await self.client.get("/api/sessions", headers=self.user("b"))).json()
            self.assertEqual(data["pools"]["windows"], dict(workers=1, queued=0, busy=1))
            self.assertEqual(data["pools"]["linux"], dict(workers=1, queued=1, busy=1))
            self.assertEqual([s["profile"] for s in data["sessions"]], [UBUNTU])
            await self.client.delete(b, headers=self.user("b"))
            report = await (await self.client.get(b + "/report", headers=self.user("b"))).json()
            self.assertEqual(report["settings"], CUSTOM)
            self.assertEqual(report["environment"], "Ubuntu 24.04 LTS x86-64, web")
            self.assertEqual(report["status"], "stopped")
            self.assertEqual((await self.client.get(a + "/report", headers=self.user("b"))).status, 404)
            await win.close()
            await linux.close()

class ManagedWindowsCatalogTests(unittest.TestCase):
    def test_managed_windows_catalog_profiles_and_environments(self):
        config = windows_config()
        profiles = catalog(config)
        for name in ("windows-server-2025-cape", "windows-11-cape"):
            self.assertIn(name, profiles)
            self.assertEqual(profiles[name].pool, "windows-cape")
        self.assertEqual(profiles["windows-11-cape"].path, r"C:\Sandbox\sample.bin")
        self.assertEqual(profiles["windows-11-cape"].coverage,
                         "Windows Security events for analyst processes, audited workspace writes and connection decisions.")
        self.assertTrue(uses_local_windows(config))
        self.assertFalse(uses_local_windows(CONFIG))
        boundary = windows_config()
        boundary["cape"]["managed"]["worker_memory_mib"] = 10240
        self.assertEqual(catalog(boundary)["windows-11-cape"].pool, "windows-cape")

    def test_managed_windows_rejects_invalid_images_licenses_and_profiles(self):
        def set_image(field, value, image="server-2025"):
            def change(config):
                config["cape"]["managed"]["windows"]["images"][image][field] = value
            return change

        def set_license(field, value):
            def change(config):
                config["cape"]["managed"]["windows"]["license"][field] = value
            return change

        def set_profile(field, value, profile="windows-11-cape"):
            def change(config):
                config["cape"]["managed"]["windows"]["profiles"][profile][field] = value
            return change

        def duplicate_profile(config):
            config["cape"]["managed"]["windows"]["profiles"]["ubuntu-24.04"] = deepcopy(
                config["cape"]["managed"]["windows"]["profiles"]["windows-11-cape"])

        for name, change in [
            ("bad path", set_image("path", "/tmp/a.qcow2")),
            ("uppercase sha", set_image("sha256", "A" * 64)),
            ("short sha", set_image("sha256", "a" * 63)),
            ("bad kind", set_image("kind", "workstation")),
            ("secure boot on bios", lambda config: config["cape"]["managed"]["windows"]["images"]["server-2025"].update(
                firmware="bios", secure_boot=True)),
            ("client without tpm", set_image("tpm", False, "client-11")),
            ("small disk", set_image("disk_gib", 16)),
            ("bad license key", set_license("key", "AAAAA-BBBBB-CCCCC-DDDDD-EEEE\n")),
            ("bad kms", set_license("kms", "http://kms:1688")),
            ("bad activate type", set_license("activate", "yes")),
            ("missing image reference", set_profile("image", "missing")),
            ("duplicate profile id", duplicate_profile),
        ]:
            config = windows_config()
            change(config)
            with self.subTest(name), self.assertRaises(ValueError):
                catalog(config)

    def test_managed_windows_rejects_invalid_worker_and_environment_rules(self):
        def set_cape(field, value):
            def change(config):
                config["cape"][field] = value
            return change

        def set_managed(field, value):
            def change(config):
                config["cape"]["managed"][field] = value
            return change

        def set_environment(index, field, value):
            def change(config):
                config["cape"]["environments"][index][field] = value
            return change

        def offline_profile_offers_web(config):
            config["cape"]["environments"][1]["run"]["network"] = ["offline", "web"]

        def deadline_too_tight(config):
            config["cape"]["environments"][0]["analysis_seconds"] = 600
            config["cape"]["environments"][0]["run"]["duration"] = [600, 300, 120]

        def unknown_windows_field(config):
            config["cape"]["managed"]["windows"]["extra"] = True

        for name, change in [
            ("multiple workers", set_cape("workers", 2)),
            ("too few cpus", set_managed("worker_cpus", 2)),
            ("too little memory", set_managed("worker_memory_mib", 10239)),
            ("live false", set_environment(0, "live", False)),
            ("linux platform on windows profile", set_environment(0, "platform", "linux")),
            ("offline profile offers web", offline_profile_offers_web),
            ("deadline without boot margin", deadline_too_tight),
            ("unknown windows field", unknown_windows_field),
        ]:
            config = windows_config()
            change(config)
            with self.subTest(name), self.assertRaises(ValueError):
                catalog(config)
