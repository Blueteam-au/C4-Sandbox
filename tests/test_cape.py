"""CAPEv2 integration contract. Only synthetic reports and loopback HTTP are used."""

import asyncio
from copy import deepcopy
from functools import partial
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

from aiohttp import ClientSession, web, WSServerHandshakeError
from aiohttp.test_utils import AioHTTPTestCase, TestClient, TestServer
import yaml

from cape_report import ReportError, load_report
from cape_worker import analyse, decode_request, run
from catalog import catalog
from environments import CAPE, CONFIG, MAX_FILE, PROFILES, REVISION, compose_env, encode_job
from jobs import Pool, Rejected
from web import Service


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = (ROOT / "src/static/cape-example.json").read_bytes()
FILE = b"C4 Sandbox report example.\r\n"
ENDPOINT = "https://192.168.137.4:8443/apiv2"
ORIGIN = "https://sandbox.test"
ALICE = {"X-C4-Subject": "alice", "Origin": ORIGIN, "Content-Type": "application/octet-stream"}
BOB = {"X-C4-Subject": "bob", "Origin": ORIGIN}


def report(value=EXAMPLE, **options):
    return load_report(value if isinstance(value, bytes) else json.dumps(value).encode(),
                       max_bytes=MAX_FILE, max_events=options.pop("max_events", 2048), **options)


class ReportTests(unittest.TestCase):
    def test_linux_file_calls_and_artifacts_exclude_buffers_and_unsuccessful_operations(self):
        raw = json.loads(EXAMPLE)
        raw["info"]["machine"]["platform"] = "linux"
        raw["info"]["started"] = "2026-01-01 23:59:59"
        raw["dropped"] = [{"name": ["/tmp/final.txt"], "path": "/host/opaque"}]

        def call(api, result, *fields):
            return {"category": "fs", "api": api, "timestamp": "00:00:01.250000", "return": result,
                    "arguments": [{"name": key, "value": value} for key, value in fields]}

        fd = ("unsigned int fd", "3 (/tmp/a)")
        buf = ("const char *buf", "private-content")
        path = ("const char *pathname", '"/tmp/a"')
        calls = [call("read", "8", fd, buf), call("write", "2", fd, buf),
                 call("renameat2", "0", ("const char *oldname", '"/tmp/a"'),
                      ("const char *newname", '"/tmp/b"')),
                 call("unlinkat", "0", path), call("read", "0", fd, buf),
                 call("write", "5", ("unsigned int fd", "1"), buf),
                 call("unlink", "-1 ENOENT", path), call("read", "1", buf),
                 call("unknown", "0", path)]
        raw["behavior"] = {"processes": [{"process_id": 8, "module_path": "/bin/cp", "calls": calls,
                                        "first_seen": "23:59:59.250000"}]}
        result = report(raw)
        self.assertEqual(result["artifacts"][0]["name"], "final.txt")
        rows = [e for e in result["events"] if e["pid"] == 8]
        self.assertEqual([(e["group"], e["target"]) for e in rows],
                         [("start", "/bin/cp"), ("read", "/tmp/a"), ("write", "/tmp/a"),
                          ("api", "/tmp/a → /tmp/b"), ("remove", "/tmp/a")])
        self.assertEqual([e["ms"] for e in rows], [250, 2250, 2250, 2250, 2250])
        self.assertNotIn("private-content", json.dumps(result))
        raw["behavior"]["processes"][0]["first_seen"] = "19:30:00.000000"
        self.assertIsNone(next(e for e in report(raw)["events"] if e["group"] == "start")["ms"])

    def test_dns_question_types_survive_the_transition_from_live_to_report(self):
        raw = json.loads(EXAMPLE)
        raw["network"] = {"dns": [{"request": "fixture.test", "type": q}
                                  for q in ("A", "AAAA", None, "invalid input")]}
        rows = [event for event in report(raw)["events"] if event["group"] == "dns"]
        self.assertEqual([event["call"] for event in rows], ["DNS A", "DNS AAAA", "DNS", "DNS"])

    def test_http_pairs_only_matching_capture_records_and_retains_repeated_requests(self):
        raw = json.loads(EXAMPLE)
        simple = {"host": "fixture.test:8088", "method": "GET", "first_seen": 1767261601.5,
                  "uri": "http://fixture.test:8088/one?private-content"}
        extended = dict(simple, uri="/one?private-content", status="200")
        raw["network"] = {"http": [simple, dict(simple, first_seen=1767261603.0)],
                          "http_ex": [extended, dict(extended, first_seen=1767261602.0, status="404")]}
        events = [e for e in report(raw)["events"] if e["group"] == "http"]
        self.assertEqual([(e["ms"], e.get("http_status")) for e in events],
                         [(1500, 200), (2000, 404), (3000, None)])
        self.assertTrue(all(e["target"] == "fixture.test:8088/one" for e in events))
        self.assertNotIn("private-content", json.dumps(events))
        # Different queries can have identical redacted display text and capture time.
        raw["network"]["http"][0]["uri"] = "http://fixture.test:8088/one?other-private-content"
        events = [e for e in report(raw)["events"] if e["group"] == "http"]
        self.assertEqual(len(events), 4)
        self.assertNotIn("private-content", json.dumps(events))
        for key in ("http", "http_ex"):
            for row in raw["network"][key]:
                row.pop("first_seen")
                row["status"] = 999
        events = [e for e in report(raw)["events"] if e["group"] == "http"]
        self.assertEqual(len(events), 4)
        self.assertTrue(all(e["ms"] is None and "http_status" not in e for e in events))

    def test_import_process_tree_files_registry_and_web(self):
        result = report()
        self.assertEqual(result["task_id"], 42)
        self.assertEqual(result["sha256"], sha256(FILE).hexdigest())
        self.assertEqual(result["duration_ms"], 45000)
        self.assertFalse(result["truncated"])
        self.assertEqual(result["artifacts"][0]["name"], "output.txt")
        self.assertEqual(len(result["signatures"]), 2)
        events = result["events"]
        self.assertEqual({e["kind"] for e in events}, {"file", "network", "process", "registry", "system"})
        self.assertEqual([(e["ms"], e["pid"]) for e in events if e["ms"] is not None],
                         [(1000, 320), (3125, 320), (5100, 824)])
        self.assertEqual(events[2]["parent"], 320)
        self.assertEqual([e["pid"] for e in events if e["call"] == "Write"], [824])
        self.assertEqual({e["group"] for e in events if e["kind"] == "network"}, {"dns", "http", "tcp", "udp"})
        self.assertTrue(all(e["ms"] is None and e["pid"] is None for e in events if e["kind"] == "network"))

    def test_windows_report_projects_process_file_registry_and_network(self):
        path = ROOT / "tests/fixtures/cape_windows_report.json"
        raw = json.loads(path.read_text())
        self.assertEqual(raw["info"]["id"], 7)
        self.assertEqual(raw["info"]["machine"]["platform"], "windows")
        self.assertEqual(raw["target"]["file"]["sha256"], "c" * 64)
        result = report(path.read_bytes(), task_id=7, sha256="c" * 64)
        self.assertEqual(result["platform"], "windows")
        self.assertEqual(result["task_id"], 7)
        self.assertEqual(result["sha256"], "c" * 64)
        self.assertFalse(result["truncated"])
        events = result["events"]
        self.assertTrue(any(e["kind"] == "process" and e["group"] == "start" and e["call"] == "Process"
                            and e["target"].endswith("sample.exe") for e in events))
        self.assertTrue(any(e["kind"] == "file" and e["group"] == "api"
                            and e["target"].endswith("drop.txt") for e in events))
        self.assertTrue(any(e["kind"] == "registry" and e["group"] == "api"
                            and e["target"] == "HKCU\\Software\\Test" for e in events))
        self.assertTrue(any(e["kind"] == "network" and e["group"] == "api"
                            and e["target"] == "203.0.113.5" for e in events))
        self.assertTrue(any(e["kind"] == "network" and e["group"] == "dns" for e in events))
        self.assertTrue(any(e["kind"] == "network" and e["group"] == "http" for e in events))
        self.assertTrue(any(e["kind"] == "file" and e["group"] == "artifact" for e in events))
        self.assertTrue(result["signatures"])
        self.assertTrue(result["artifacts"])
        output = json.dumps(result).lower()
        self.assertNotIn("secret", output)
        self.assertNotIn("cmd.exe /c", output)
        bounded = report(path.read_bytes(), max_events=3)
        self.assertTrue(bounded["truncated"])
        self.assertLessEqual(len(bounded["events"]), 3)
        for options in ({"task_id": 8}, {"sha256": "d" * 64},
                        {"task_id": 7}, {"sha256": "c" * 64}):
            with self.assertRaises(ReportError):
                report(path.read_bytes(), **options)
        oversized = deepcopy(raw)
        oversized["behavior"]["processes"][0]["calls"] = [
            {"category": "unknown", "api": "Noop", "arguments": []}] * 10001
        self.assertTrue(report(oversized, max_events=20000)["truncated"])

    def test_exclude_sensitive_fields_and_keep_rule_names(self):
        raw = json.loads(EXAMPLE)
        raw["CAPE"] = {"configs": [{"Demo": {"key": "sensitive-value"}}],
                       "payloads": [{"name": "part.bin", "data": "sensitive-value", "size": 5}]}
        raw["target"]["file"]["cape_yara"] = [{"name": "rule_one", "strings": ["sensitive-value"]}]
        raw["network"]["http"][0].update(uri="https://name:sensitive-value@example.org/index?q=sensitive-value",
                                         data="sensitive-value", headers={"Cookie":"sensitive-value"})
        raw["signatures"][0].update(data=["sensitive-value"], ttps=["T1234", "x"])
        raw["behavior"]["processes"][0]["environ"] = {"private": "sensitive-value"}
        raw["debug"] = {"errors": ["sensitive-value"]}
        result = report(raw)
        self.assertTrue(result["has_errors"])
        self.assertNotIn("sensitive-value", json.dumps(result))
        self.assertIn("example.org/index", json.dumps(result))
        self.assertEqual(result["families"], ["Demo"])
        self.assertEqual(result["rules"], ["rule_one"])
        self.assertEqual(result["signatures"][0]["ttps"], ["T1234"])
        self.assertEqual(result["artifacts"][-1]["kind"], "Payload")

    def test_partial_reports_and_bounded_results(self):
        raw = json.loads(EXAMPLE)
        raw["behavior"] = {"processtree": [{"pid": 1, "name": "one", "children": [{"pid": 2, "name": "two"}]}]}
        raw["info"].pop("duration")
        raw["target"]["file"].pop("size")
        result = report(raw, max_events=2)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["events"][1]["parent"], 1)
        self.assertIsNone(result["duration_ms"])
        self.assertIsNone(result["size"])
        raw["network"]["dns"] = [{"request":"長" * 190}] * 4000
        result = report(raw)
        self.assertTrue(result["truncated"])
        self.assertLess(len(json.dumps(result, ensure_ascii=False).encode()), 1 << 20)

    def test_invalid_report_or_wrong_task_or_sample_rejected(self):
        for value in (b"", b"[]", b"{}", b'{"info":1,"info":2}', b"bad", b"\xff", b"PK\003\004",
                      {"info":{"id":2}, "target":{"file":{"sha256":"not-a-hash"}}}):
            with self.assertRaises(ReportError):
                report(value)
        for task, checksum in [(41, sha256(FILE).hexdigest()), (42, "0" * 64)]:
            with self.assertRaisesRegex(ReportError, "different task or file"):
                report(task_id=task, sha256=checksum)
        with self.assertRaises(ReportError):
            load_report(EXAMPLE, max_bytes=5, max_events=99)


class ConfigurationTests(unittest.TestCase):
    def test_only_private_operator_selected_endpoints(self):
        config = deepcopy(CONFIG)
        config["cape"].update(workers=1, api_url=ENDPOINT)
        catalog(config)
        for url in (None, "https://example.org/apiv2", "http://10.0.0.4/apiv2", "https://10.0.0.4/apiv2/",
                    "https://127.0.0.1/apiv2", "https://10.0.0.4:65536/apiv2", ENDPOINT+"?x=1",
                    "https://169.254.169.254/apiv2", "https://1.1.1.1/apiv2"):
            config["cape"]["api_url"] = url
            with self.subTest(url=url), self.assertRaises(ValueError):
                catalog(config)
        for change in ({"machine":None}, {"machine":"all"}, {"machine":"one,two"},
                       {"platform":"other"}, {"analysis_seconds":9999}):
            config["cape"]["api_url"] = ENDPOINT
            config["cape"]["environments"] = [CAPE["environments"][0] | change]
            with self.assertRaises(ValueError):
                catalog(config)

    def test_switch_worker_and_remote_independently(self):
        settings = deepcopy(CONFIG)
        with patch("environments.CONFIG", settings):
            self.assertNotIn("compose.cape", compose_env()["COMPOSE_FILE"])
            settings["cape"]["workers"] = 2
            self.assertTrue(compose_env()["COMPOSE_FILE"].endswith(":compose.cape.yml"))
            self.assertEqual(compose_env()["CAPE_WORKERS"], 2)
            settings["cape"]["api_url"] = ENDPOINT
            self.assertTrue(compose_env()["COMPOSE_FILE"].endswith(":compose.cape.yml:compose.cape-api.yml"))
            del settings["cape"]
            catalog(settings)
            self.assertNotIn("compose.cape", compose_env()["COMPOSE_FILE"])
        local = yaml.safe_load((ROOT / "compose.cape.yml").read_text())["services"]["cape"]
        self.assertEqual(local["network_mode"], "none")
        self.assertEqual(local["cap_drop"], ["ALL"])
        self.assertNotIn("cape-private", str(local))
        remote = yaml.safe_load((ROOT / "compose.cape-api.yml").read_text())["services"]
        self.assertEqual(set(remote), {"cape"})
        self.assertTrue(remote["cape"]["volumes"][0]["read_only"])

    def test_queue_and_worker_enforce_the_same_configuration(self):
        with patch.dict(CAPE, workers=1):
            pool = Pool()
            imported = pool.submit("a", "report.json", "cape-import", EXAMPLE, 0)
            self.assertIsNone(pool.claim(1, "linux"))
            self.assertIs(pool.claim(1, "cape"), imported)
            self.assertEqual(decode_request(encode_job(imported)), ("report.json", None, EXAMPLE))
            with self.assertRaises(Rejected):
                pool.submit("b", "sample.txt", "cape-submit", FILE, 0, "default")
            with self.assertRaises(Rejected):
                pool.submit("b", "sample.txt", "cape-import", FILE, 0, "default")
            with patch.dict(CAPE, api_url=ENDPOINT):
                job = pool.submit("b", "sample.txt", "cape-submit", FILE, 0, "default")
                self.assertEqual(decode_request(encode_job(job))[1], CAPE["environments"][0])
                for invalid in (b"invalid", encode_job(job).replace(b"default", b"arbitrary"),
                                encode_job(job).replace(REVISION.encode(), b"old")):
                    with self.assertRaises(ValueError):
                        decode_request(invalid)
                job.accept({"task_id": 123, "phase": "reported"}, 2)
                job.accept({"report": report()}, 3)
                self.assertEqual(job.status, "failed")
                self.assertIsNone(job.findings)


def windows_managed():
    config = deepcopy(CONFIG)
    managed = {
        "revision": "a" * 40,
        "control_cidr": "192.168.119.0/30",
        "result_port": 2042,
        "poll_ms": 200,
        "worker_cpus": 4,
        "worker_memory_mib": 16384,
        "scratch_mib": 1024,
        "windows": {
            "images": {
                "client": {
                    "path": "/app/windows/client.qcow2",
                    "sha256": "b" * 64,
                    "kind": "client",
                    "firmware": "uefi",
                    "secure_boot": True,
                    "tpm": True,
                    "disk_gib": 80,
                },
            },
            "profiles": {
                "windows-11-cape": {
                    "label": "Windows 11",
                    "image": "client",
                    "vcpus": [2],
                    "memory_mib": [4096],
                    "resolution": ["1280x720"],
                    "duration": [120],
                    "boot_timeout": 420,
                    "network": "web",
                },
            },
        },
    }
    entry = {
        "id": "c4-windows",
        "label": "C4 Windows",
        "machine": "win11",
        "platform": "windows",
        "live": True,
        "profile": "windows-11-cape",
        "analysis_seconds": 120,
        "run": {"duration": [120], "network": ["web", "offline"]},
    }
    config["cape"].update(workers=1, api_url="", managed=managed, environments=[entry])
    profiles = dict(PROFILES)
    profiles["windows-11-cape"] = SimpleNamespace(
        id="windows-11-cape", pool="windows-cape", image="client", network="web",
        boot_timeout=420, vcpus=(2,), memory_mib=(4096,), resolution=("1280x720",),
        duration=(120,), modes=("inspect",), web_ports=(80,),
    )
    return config, profiles


class ManagedPhaseTests(unittest.TestCase):
    def windows_job(self, config, profiles, now=0):
        with patch.dict(CAPE, config["cape"]), patch("jobs.PROFILES", profiles), \
                patch("environments.PROFILES", profiles):
            pool = Pool()
            job = pool.submit("alice", "sample.bin", "cape-submit", FILE, now, "c4-windows")
            return pool.claim(now, "cape")

    def test_managed_windows_preparing_phase_extends_deadline_and_is_cancellable(self):
        config, profiles = windows_managed()
        with patch.dict(CAPE, config["cape"]), patch("jobs.PROFILES", profiles), \
                patch("environments.PROFILES", profiles):
            pool = Pool()
            job = pool.submit("alice", "sample.bin", "cape-submit", FILE, 0, "c4-windows")
            job = pool.claim(0, "cape")
            now = 10
            job.accept({"phase": "preparing"}, now)
            self.assertEqual(job.status, "running")
            self.assertEqual(job.cape["phase"], "preparing")
            self.assertIsNone(job.cape["task_id"])
            self.assertEqual(
                job.deadline,
                now + CAPE["deadline_seconds"] + profiles["windows-11-cape"].boot_timeout,
            )
            self.assertGreater(job.summary(now)["remaining"], CAPE["deadline_seconds"])
            job.finish("stopped", now + 1)
            self.assertEqual(job.status, "stopped")

    def test_preparing_phase_rejects_task_id_after_task_phase_and_non_managed_jobs(self):
        config, profiles = windows_managed()
        with patch.dict(CAPE, config["cape"]), patch("jobs.PROFILES", profiles), \
                patch("environments.PROFILES", profiles):
            with_task = self.windows_job(config, profiles)
            with_task.accept({"phase": "preparing", "task_id": 42}, 10)
            self.assertEqual(with_task.status, "failed")

            after_task = self.windows_job(config, profiles, now=10)
            after_task.accept({"phase": "pending", "task_id": 42}, 11)
            after_task.accept({"phase": "preparing"}, 12)
            self.assertEqual(after_task.status, "failed")

        with patch.dict(CAPE, workers=1, api_url=ENDPOINT):
            pool = Pool()
            remote = pool.submit("alice", "sample.bin", "cape-submit", FILE, 0, "default")
            remote = pool.claim(0, "cape")
            remote.accept({"phase": "preparing"}, 10)
            self.assertEqual(remote.status, "failed")

        with patch.dict(CAPE, workers=1):
            pool = Pool()
            imported = pool.submit("alice", "report.json", "cape-import", EXAMPLE, 0)
            imported = pool.claim(0, "cape")
            imported.accept({"phase": "preparing"}, 10)
            self.assertEqual(imported.status, "failed")

    def test_managed_windows_task_phase_resets_deadline(self):
        config, profiles = windows_managed()
        with patch.dict(CAPE, config["cape"]), patch("jobs.PROFILES", profiles), \
                patch("environments.PROFILES", profiles):
            pool = Pool()
            job = pool.submit("alice", "sample.bin", "cape-submit", FILE, 0, "c4-windows")
            job = pool.claim(0, "cape")
            job.accept({"phase": "preparing"}, 10)
            self.assertEqual(
                job.deadline,
                10 + CAPE["deadline_seconds"] + profiles["windows-11-cape"].boot_timeout,
            )
            job.accept({"phase": "pending", "task_id": 42}, 20)
            self.assertEqual(job.deadline, 20 + CAPE["deadline_seconds"])
            self.assertEqual((job.cape["phase"], job.cape["task_id"]), ("pending", 42))
            job.accept({"phase": "running", "task_id": 42}, 30)
            self.assertEqual(job.deadline, 20 + CAPE["deadline_seconds"])

    def test_ui_preparing_label_only_while_job_is_running(self):
        source = (ROOT / "src/static/app.js").read_text(encoding="utf-8")
        self.assertRegex(
            source,
            r'const stateLabel = job => job\?\.status === "running" && job\.cape\?\.phase === "preparing"',
        )
        self.assertRegex(source, r'\?\s*"Preparing"\s*:\s*states\[job\.status\]')


class PrivateAPITests(unittest.IsolatedAsyncioTestCase):
    async def test_binary_and_options_posted_together(self):
        await self.request(settings=dict(duration=60, priority=2, package="exe", arguments="--version",
                                         memory=True, route="none", enforce_timeout=False))
        self.assertEqual(self.fields, dict(machine="demo", platform="windows", timeout="60", package="exe",
                                           options="arguments=--version", priority="2", route="none", memory="1",
                                           enforce_timeout="0"))

    async def asyncSetUp(self):
        self.requests = []
        self.statuses = ["pending", "running", "completed", "reported"]
        self.ids = [42]
        self.raw = EXAMPLE

        async def create(request):
            self.requests.append((request.method, request.path))
            form = await request.post()
            self.assertEqual(form["file"].filename, "sample.txt")
            self.assertEqual(form["file"].file.read(), FILE)
            self.assertEqual(form["machine"], "demo")
            self.assertEqual(form["platform"], "windows")
            self.fields = {key: value for key, value in form.items() if key != "file"}
            return web.json_response({"error":[], "errors":[], "data":{"task_ids":self.ids}})

        async def status(request):
            self.requests.append((request.method, request.path))
            return web.json_response({"error":False, "data":self.statuses.pop(0), "has_errors":True})

        async def get_report(request):
            self.requests.append((request.method, request.path))
            if self.raw is None:
                raise web.HTTPFound("/other")
            return web.Response(body=self.raw, content_type="application/json")

        app = web.Application()
        app.router.add_post("/apiv2/tasks/create/file/", create)
        app.router.add_get("/apiv2/tasks/status/42/", status)
        app.router.add_get("/apiv2/tasks/get/report/42/json/", get_report)
        self.server = TestServer(app)
        await self.server.start_server()
        self.addAsyncCleanup(self.server.close)

    async def request(self, **extra):
        # Bypass the production endpoint setting only inside this loopback fixture.
        with patch.dict(CAPE, api_url=str(self.server.make_url("/apiv2")), poll_seconds=0, report_mib=1):
            async with ClientSession() as client:
                env = CAPE["environments"][0] | dict(machine="demo", platform="windows") | extra
                return await analyse(client, "private-original.txt", FILE, env, self.progress)

    async def progress(self, task, phase):
        self.assertEqual(task, 42)
        self.assertIn(phase, ("pending", "running", "completed", "reported"))

    async def test_submit_once_and_wait_for_reporting(self):
        result = await self.request()
        self.assertEqual(self.fields, {"machine": "demo", "platform": "windows", "timeout": "120"})
        self.assertEqual(result["task_id"], 42)
        self.assertTrue(result["has_errors"])
        self.assertEqual(self.requests, [("POST", "/apiv2/tasks/create/file/")] +
                         [("GET", "/apiv2/tasks/status/42/")] * 4 + [("GET", "/apiv2/tasks/get/report/42/json/")])

    async def test_bad_submission_or_task_does_not_fetch_a_report(self):
        self.ids = [41, 42]
        with self.assertRaisesRegex(ReportError, "single"):
            await self.request()
        self.assertEqual(len(self.requests), 1)
        self.ids = [42]
        self.statuses = ["failed_processing"]
        with self.assertRaisesRegex(ReportError, "finish"):
            await self.request()
        self.assertEqual(len(self.requests), 3)

    async def test_no_redirects_wrong_reports_or_oversized_downloads(self):
        for body, reason in [(None, "HTTP 302"), (EXAMPLE.replace(b'"id": 42', b'"id": 7'), "different"),
                             (b"." * (1024 * 1024 + 1), "limit")]:
            self.statuses = ["reported"]
            self.raw = body
            with self.subTest(reason=reason), self.assertRaisesRegex(ReportError, reason):
                await self.request()


class ServiceTests(AioHTTPTestCase):
    async def get_application(self):
        config = patch.dict(CAPE, workers=1)
        config.start()
        self.addCleanup(config.stop)
        self.service = Service(ORIGIN, cape=True)
        return self.service.app()

    async def test_settings_survive_browser_broker_and_worker(self):
        run = dict(duration=[120, 60], package=["auto", "bash"], enforce_timeout=[True, False],
                   arguments=["", "--version"], priority=[1, 2], memory=[False, True], route=["none"])
        entry = CAPE["environments"][0] | dict(run=run)
        with patch.dict(CAPE, api_url=ENDPOINT, environments=[entry]):
            endpoint = "/api/sessions"
            data = await (await self.client.get(endpoint, headers=ALICE)).json()
            self.assertEqual(data["cape"]["environments"][0]["choices"], run)
            path = endpoint + "?name=demo.bin&mode=cape-submit&profile=default"
            headers = ALICE | {"X-C4-Environment": REVISION}
            key = "X-C4-CAPE-Settings"
            for bad in ('null', '[]', '{"duration": "60"}', '{"duration": 60, "duration": 60}',
                        '{"priority": true}', '{"machine":"other"}', '{"route":"internet"}',
                        '{"package":"unknown"}', '{"options":"raw"}', '{"memory":1}', '{"vcpus":2}'):
                with self.subTest(bad=bad):
                    result = await self.client.post(path, headers=headers | {key: bad}, data=FILE)
                    self.assertEqual(result.status, 400)
            for mode in ("inspect", "cape-import"):
                result = await self.client.post(endpoint + "?name=x&mode=" + mode,
                                                headers=headers | {key: "{}"}, data=FILE)
                self.assertEqual(result.status, 400)
            chosen = {name: choices[-1] for name, choices in run.items()}
            result = await self.client.post(path, headers=headers | {key: json.dumps(chosen)}, data=FILE)
            self.assertEqual(result.status, 201)
            self.assertEqual((await result.json())["settings"], chosen)
            job = self.service.pool.claim(monotonic(), "cape")
            encoded = encode_job(job)
            self.assertEqual(decode_request(encoded), ("demo.bin", entry | {"settings": chosen}, FILE))
            with self.assertRaises(ValueError):
                decode_request(encoded.replace(b'--version', b'not-allowed'))

    async def test_report_import_through_broker_and_owner_scoped_export(self):
        broker = web.Application()
        broker.router.add_get("/cape", partial(self.service.register, pool="cape"))
        endpoint = "/api/sessions"
        # Large reports travel in a single frame, unlike interactive telemetry.
        raw = json.loads(EXAMPLE)
        raw["network"]["domains"] = [{"domain": f"example-{i}.test"} for i in range(1500)]
        async with TestClient(TestServer(broker)) as workers:
            channel = await workers.ws_connect("/cape?revision=" + REVISION)
            response = await self.client.post(endpoint + "?mode=cape-import&name=report.json",
                                              data=json.dumps(raw).encode(), headers=ALICE)
            self.assertEqual(response.status, 201)
            task = await response.json()
            self.assertIsNone(task["sha256"])
            path = endpoint + "/" + task["id"]
            second = await self.client.post(endpoint + "?mode=inspect&name=test", data=FILE, headers=ALICE)
            self.assertEqual(second.status, 409)
            slot, = self.service.slots
            await self.service.assign(slot)
            with patch("cape_worker.analyse", new=AsyncMock(side_effect=AssertionError("No submission for imports"))):
                await asyncio.wait_for(run(channel, None), 3)
                await channel.close()
            details = await (await self.client.get(path, headers=ALICE)).json()
            self.assertEqual(details["status"], "completed")
            self.assertGreater(len(details["events"]), 1500)
            self.assertGreater(len(json.dumps(details["events"])), 128 << 10)
            self.assertEqual(details["name"], "example.txt")
            self.assertEqual(details["sha256"], sha256(FILE).hexdigest())
            self.assertEqual(details["findings"]["signatures"][0]["name"], "example_file_activity")
            self.assertEqual((await self.client.get(path + "/report")).status, 401)
            self.assertEqual((await self.client.get(path + "/report", headers=BOB)).status, 404)
            export = await self.client.get(path + "/report", headers=ALICE)
            self.assertEqual((await export.json())["events"], details["events"])
            self.assertIn("attachment", export.headers["Content-Disposition"])
            with self.assertRaises(WSServerHandshakeError) as denied:
                await self.client.ws_connect(path + "/desktop", headers=ALICE)
            self.assertEqual(denied.exception.status, 409)
            self.service.pool.expire(monotonic() + 86401)
            self.assertEqual((await self.client.get(path, headers=ALICE)).status, 404)

    async def test_managed_pcap_download_is_owner_scoped(self):
        endpoint = "/api/sessions"
        with TemporaryDirectory() as temp, patch("web.PCAPS", Path(temp)), patch.dict(CAPE, api_url=ENDPOINT):
            response = await self.client.post(endpoint + "?name=demo.bin&mode=cape-submit&profile=default",
                                              data=FILE, headers=ALICE | {"X-C4-Environment": REVISION})
            self.assertEqual(response.status, 201)
            task = await response.json()
            path = endpoint + "/" + task["id"]
            job = self.service.pool.claim(monotonic(), "cape")
            job.accept({"phase": "running", "task_id": 42}, monotonic())
            capture = f"{sha256(FILE).hexdigest()[:16]}-42-0123456789abcdef.pcap"
            (Path(temp) / capture).write_bytes(b"pcap-data")
            captured = report()
            captured["capture"] = capture
            job.accept({"report": captured}, monotonic())
            details = await (await self.client.get(path, headers=ALICE)).json()
            self.assertTrue(details["pcap"])
            self.assertNotIn("capture", details["findings"])
            self.assertEqual((await self.client.get(path + "/pcap")).status, 401)
            self.assertEqual((await self.client.get(path + "/pcap", headers=BOB)).status, 404)
            download = await self.client.get(path + "/pcap", headers=ALICE)
            self.assertEqual(download.status, 200)
            self.assertEqual(await download.read(), b"pcap-data")
            self.assertIn("sandbox-" + task["id"] + ".pcap", download.headers["Content-Disposition"])
            self.assertEqual(download.headers["Content-Type"], "application/vnd.tcpdump.pcap")
            (Path(temp) / capture).unlink()
            self.assertEqual((await self.client.get(path + "/pcap", headers=ALICE)).status, 404)
            imported = await self.client.post(endpoint + "?mode=cape-import&name=report.json",
                                              data=EXAMPLE, headers=ALICE)
            imported_path = endpoint + "/" + (await imported.json())["id"]
            self.assertEqual((await (await self.client.get(imported_path, headers=ALICE)).json())["pcap"], False)
            self.assertEqual((await self.client.get(imported_path + "/pcap", headers=ALICE)).status, 404)
            imported_job = self.service.pool.claim(monotonic(), "cape")
            rejected = report()
            rejected["capture"] = capture
            imported_job.accept({"report": rejected}, monotonic())
            self.assertEqual((imported_job.status, imported_job.findings), ("failed", None))
            self.assertFalse(imported_job.summary(monotonic())["pcap"])

    async def test_server_configuration_controls_submission(self):
        endpoint = "/api/sessions"
        data = await (await self.client.get(endpoint, headers=ALICE)).json()
        self.assertEqual(data["cape"], {"environments":[]})
        for query in ["mode=cape-submit&profile=default", "mode=cape-import&vcpus=1", "mode=cape-import&profile=x",
                      "mode=cape-import&api_url=ignored", "mode=cape-submit&machine=ignored"]:
            response = await self.client.post(endpoint + "?name=a&" + query, data=FILE, headers=ALICE)
            self.assertEqual(response.status, 400)
        with patch.dict(CAPE, api_url=ENDPOINT):
            data = await (await self.client.get(endpoint, headers=ALICE)).json()
            self.assertNotIn(ENDPOINT, json.dumps(data))
            self.assertNotIn("machine", data["cape"]["environments"][0])
            response = await self.client.post(endpoint + "?name=a&mode=cape-submit&profile=default",
                                              data=FILE, headers=ALICE)
            self.assertEqual(response.status, 201)
            job = self.service.pool.claim(monotonic(), "cape")
            job.accept({"phase": "running", "task_id": 42}, monotonic())
            job.accept({"report": report()}, monotonic())
            self.assertEqual(job.status, "completed")
            self.assertEqual(job.name, "a")
            self.assertEqual(job.cape["task_id"], 42)

    async def test_stopping_remote_tracking_preserves_the_id_and_releases_the_worker(self):
        broker = web.Application()
        broker.router.add_get("/cape", partial(self.service.register, pool="cape"))
        endpoint = "/api/sessions"
        with patch.dict(CAPE, api_url=ENDPOINT):
            response = await self.client.post(endpoint + "?name=a&mode=cape-submit&profile=default",
                                              data=FILE, headers=ALICE)
            path = endpoint + "/" + (await response.json())["id"]
            async with TestClient(TestServer(broker)) as workers:
                channel = await workers.ws_connect("/cape?revision=" + REVISION)
                slot, = self.service.slots
                await self.service.assign(slot)
                self.assertEqual(decode_request(await channel.receive_bytes())[2], FILE)
                await channel.send_json({"phase": "running", "task_id": 42})
                async with asyncio.timeout(2):
                    while slot.job.status != "running":
                        await asyncio.sleep(.01)
                self.assertEqual((await self.client.delete(path, headers=BOB)).status, 404)
                stopped = await (await self.client.delete(path, headers=ALICE)).json()
                self.assertEqual(stopped["status"], "stopped")
                self.assertEqual(stopped["cape"]["task_id"], 42)
                self.assertIsNone(stopped["findings"])
                # Closing the socket ends local polling without a second API operation.
                await asyncio.wait_for(asyncio.gather(self.service.assign(slot), channel.receive()), 3)
                self.assertTrue(channel.closed)
                followup = await self.client.post(endpoint + "?mode=cape-import&name=report.json",
                                                  data=EXAMPLE, headers=ALICE)
                self.assertEqual(followup.status, 201)
