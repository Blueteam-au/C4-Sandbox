"""One disposable Linux CAPEv2 worker per slot on the C4 sandbox host."""

from copy import deepcopy
import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

import yaml

from cape_worker import decode_request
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


class ManagedTests(TestCase):
    def test_managed_overlay_isolated_and_no_persistent_analysis_volume(self):
        root = Path(__file__).resolve().parents[1]
        service = yaml.safe_load((root / "compose.cape-managed.yml").read_text())["services"]["cape"]
        self.assertEqual(service["build"]["target"], "cape-managed")
        self.assertEqual(set(service["devices"]), {"/dev/kvm:/dev/kvm:rw", "/dev/net/tun:/dev/net/tun:rw"})
        self.assertEqual(service["volumes"], ["./boot:/app/boot:ro"])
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
