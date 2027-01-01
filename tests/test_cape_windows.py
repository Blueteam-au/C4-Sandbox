import asyncio
from contextlib import redirect_stderr
from copy import deepcopy
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import stat
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

import cape_snapshots
import cape_windows
from cape_qmp import incoming_uri
from cape_snapshots import SnapshotError, commit_snapshot, snapshot_key, snapshot_path, verify_snapshot
from cape_windows import (
    build_snapshot,
    cleanup_work,
    check_free_space,
    ensure_snapshot,
    make_seed,
    prepare_job,
    qemu_command,
    seed_payload,
    start_swtpm,
    stop_swtpm,
    verify_guest_images,
)
from environments import CONFIG, REVISION
from windows_images import write_manifest


SERVER_BYTES = b"server image bytes"
CLIENT_BYTES = b"client image bytes!"


def synthetic_config():
    config = deepcopy(CONFIG)
    windows = {
        "license": {
            "key": "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE",
            "kms": "kms.example.test:1688",
            "activate": True,
        },
        "images": {
            "server": {
                "path": "/app/windows/server.qcow2",
                "sha256": sha256(SERVER_BYTES).hexdigest(),
                "kind": "server",
                "firmware": "bios",
                "secure_boot": False,
                "tpm": False,
                "disk_gib": 64,
            },
            "client": {
                "path": "/app/windows/client.qcow2",
                "sha256": sha256(CLIENT_BYTES).hexdigest(),
                "kind": "client",
                "firmware": "uefi",
                "secure_boot": True,
                "tpm": True,
                "disk_gib": 64,
            },
        },
        "profiles": {
            "windows-server-2025-cape": {
                "label": "Windows Server 2025 CAPE",
                "image": "server",
                "vcpus": [2],
                "memory_mib": [8192],
                "resolution": ["1280x720"],
                "duration": [120],
                "boot_timeout": 600,
                "network": "web",
            },
            "windows-11-cape": {
                "label": "Windows 11 CAPE",
                "image": "client",
                "vcpus": [2, 4],
                "memory_mib": [4096, 8192],
                "resolution": ["1280x720"],
                "duration": [120],
                "boot_timeout": 600,
                "network": "web",
            },
            "windows-11-offline": {
                "label": "Windows 11 Offline",
                "image": "client",
                "vcpus": [2],
                "memory_mib": [4096],
                "resolution": ["1280x720"],
                "duration": [120],
                "boot_timeout": 600,
                "network": "offline",
            },
        },
    }
    config["cape"] = {
        "workers": 1,
        "api_url": "",
        "managed": {
            "revision": "a" * 40,
            "control_cidr": "192.168.119.0/30",
            "result_port": 2042,
            "poll_ms": 200,
            "worker_cpus": 4,
            "worker_memory_mib": 16384,
            "scratch_mib": 1024,
            "windows": windows,
        },
        "environments": [
            {
                "id": "windows-11",
                "label": "Windows 11",
                "machine": "win11",
                "platform": "windows",
                "profile": "windows-11-cape",
                "live": True,
                "analysis_seconds": 120,
                "run": {"network": ["web", "offline"], "duration": [120]},
            }
        ],
        "deadline_seconds": 900,
        "poll_seconds": 5,
        "report_mib": 16,
    }
    # Keep the synthetic guest network aligned with the fixture runtime.
    config["linux"]["guest_cidr"] = "10.0.2.0/24"
    return config


def synthetic_profiles():
    return {
        "windows-server-2025-cape": SimpleNamespace(
            id="windows-server-2025-cape", pool="windows-cape", image="server", network="web"
        ),
        "windows-11-cape": SimpleNamespace(
            id="windows-11-cape", pool="windows-cape", image="client", network="web"
        ),
        "windows-11-offline": SimpleNamespace(
            id="windows-11-offline", pool="windows-cape", image="client", network="offline"
        ),
    }


def web_settings():
    return {
        "vcpus": 2,
        "memory_mib": 4096,
        "resolution": "1280x720",
        "duration": 120,
        "network": "web",
        "enforce_timeout": True,
        "package": "auto",
        "procdump": False,
    }


def offline_settings():
    return web_settings() | {"network": "offline"}


def synthetic_entry(profile="windows-11-cape", network="web", **overrides):
    entry = {
        "id": "windows-11",
        "label": "Windows 11",
        "machine": "win11",
        "platform": "windows",
        "profile": profile,
        "live": True,
        "analysis_seconds": 120,
        "run": {"network": ["web", "offline"], "duration": [120]},
        "settings": web_settings() if network == "web" else offline_settings(),
    }
    entry.update(overrides)
    return entry


class CapeWindowsTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "windows"
        self.root.mkdir()
        self.root.chmod(0o711)
        for name, data in (("server.qcow2", SERVER_BYTES), ("client.qcow2", CLIENT_BYTES)):
            path = self.root / name
            path.write_bytes(data)
            path.chmod(0o444)
        self.config = synthetic_config()
        write_manifest(self.config, self.root, REVISION)
        self.profiles = synthetic_profiles()
        self.image_client = self.config["cape"]["managed"]["windows"]["images"]["client"]
        self.image_server = self.config["cape"]["managed"]["windows"]["images"]["server"]

    def test_seed_payload_carries_network_and_public_license(self):
        entry = synthetic_entry()
        payload = seed_payload(entry, web_settings(), self.config)
        self.assertEqual(
            set(payload),
            {"controller", "result_port", "machine", "address", "prefix", "web", "license"},
        )
        self.assertEqual(payload["controller"], "192.168.119.1")
        self.assertEqual(payload["address"], "192.168.119.2")
        self.assertEqual(payload["prefix"], 30)
        self.assertEqual(payload["result_port"], 2042)
        self.assertEqual(payload["machine"], "win11")
        self.assertEqual(
            payload["web"],
            {
                "address": "10.0.2.15",
                "prefix": 24,
                "gateway": "10.0.2.2",
                "dns": list(self.config["web"]["dns"]),
            },
        )
        self.assertEqual(payload["license"], self.config["cape"]["managed"]["windows"]["license"])
        # The license is copied, not aliased to the shared settings object.
        payload["license"]["activate"] = False
        self.assertTrue(self.config["cape"]["managed"]["windows"]["license"]["activate"])
        text = json.dumps(payload)
        self.assertNotIn("/app/windows", text)
        self.assertNotIn("server.qcow2", text)
        self.assertNotIn("client.qcow2", text)

        offline = seed_payload(entry, offline_settings(), self.config)
        self.assertIsNone(offline["web"])
        self.assertEqual(offline["address"], "192.168.119.2")

    def test_qemu_command_builds_client_uefi_secure_tpm_and_web_flags(self):
        job_dir = self.base / "job"
        seed = job_dir / "seed.iso"
        ovmf_vars = job_dir / "OVMF_VARS.fd"
        swtpm_socket = job_dir / "swtpm.sock"
        cmd = qemu_command(
            job_dir,
            self.profiles["windows-11-cape"],
            web_settings(),
            self.image_client,
            seed,
            ovmf_vars=ovmf_vars,
            swtpm_socket=swtpm_socket,
        )
        self.assertEqual(cmd[0], "qemu-system-x86_64")
        self.assertEqual(cmd[cmd.index("-machine") + 1], "q35,accel=kvm,smm=on")
        self.assertIn("on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny", cmd)
        self.assertEqual(cmd[cmd.index("-smp") + 1], "2")
        self.assertEqual(cmd[cmd.index("-m") + 1], "4096")
        self.assertIn(f"unix:{job_dir}/display", cmd)
        self.assertIn("VGA,xres=1280,yres=720", cmd)
        joined = " ".join(cmd)
        self.assertIn("driver=cfi.pflash01,property=secure,value=on", cmd)
        self.assertIn(f"if=pflash,format=raw,readonly=on,file={cape_windows.OVMF_CODE_SECBOOT}", cmd)
        self.assertIn(f"if=pflash,format=raw,file={ovmf_vars}", cmd)
        self.assertIn(f"socket,id=swtpm,path={swtpm_socket}", joined)
        self.assertIn("emulator,id=tpm0,chardev=swtpm", cmd)
        self.assertIn("tpm-crb,tpmdev=tpm0", cmd)
        self.assertIn("tap,id=control,ifname=c4ctl,script=no,downscript=no", cmd)
        self.assertIn("virtio-net-pci,netdev=control,mac=52:54:00:12:34:56", cmd)
        self.assertIn(f"user,id=web,net={self.config['linux']['guest_cidr']},ipv6=off", cmd)
        self.assertIn("virtio-net-pci,netdev=web,mac=52:54:00:12:34:57", cmd)
        self.assertIn(f"filter-dump,id=pcap,netdev=web,file={job_dir}/dump.pcap", cmd)
        self.assertIn(f"file={job_dir}/overlay.qcow2,if=virtio,format=qcow2", cmd)
        self.assertIn(f"file={seed},media=cdrom,readonly=on", cmd)

        # Pinned OVMF paths match the Debian ovmf package layout.
        self.assertEqual(str(cape_windows.OVMF_CODE), "/usr/share/OVMF/OVMF_CODE_4M.fd")
        self.assertEqual(
            str(cape_windows.OVMF_CODE_SECBOOT), "/usr/share/OVMF/OVMF_CODE_4M.secboot.fd"
        )
        self.assertEqual(str(cape_windows.OVMF_VARS), "/usr/share/OVMF/OVMF_VARS_4M.fd")
        self.assertEqual(
            str(cape_windows.OVMF_VARS_SECBOOT), "/usr/share/OVMF/OVMF_VARS_4M.ms.fd"
        )

        offline = qemu_command(
            job_dir,
            self.profiles["windows-11-offline"],
            offline_settings(),
            self.image_client,
            seed,
            ovmf_vars=ovmf_vars,
            swtpm_socket=swtpm_socket,
        )
        offline_joined = " ".join(offline)
        self.assertNotIn("filter-dump", offline_joined)
        self.assertNotIn("netdev=web", offline_joined)
        self.assertNotIn("52:54:00:12:34:57", offline_joined)
        self.assertIn("52:54:00:12:34:56", offline_joined)

        alternate = deepcopy(self.config)
        alternate["linux"]["guest_cidr"] = "10.0.42.0/24"
        alternate_cmd = qemu_command(
            job_dir,
            self.profiles["windows-11-cape"],
            web_settings(),
            self.image_client,
            seed,
            ovmf_vars=ovmf_vars,
            swtpm_socket=swtpm_socket,
            config=alternate,
        )
        self.assertIn("user,id=web,net=10.0.42.0/24,ipv6=off", alternate_cmd)

        server = qemu_command(
            job_dir,
            self.profiles["windows-server-2025-cape"],
            web_settings(),
            self.image_server,
            seed,
            ovmf_vars=None,
            swtpm_socket=None,
        )
        server_joined = " ".join(server)
        self.assertEqual(server[server.index("-machine") + 1], "q35,accel=kvm")
        self.assertNotIn("pflash", server_joined)
        self.assertNotIn("OVMF", server_joined)
        self.assertNotIn("tpm", server_joined)
        self.assertNotIn("smm=on", server_joined)

        uefi_server = dict(self.image_server, firmware="uefi")
        uefi_vars = job_dir / "OVMF_VARS.fd"
        uefi = qemu_command(
            job_dir,
            self.profiles["windows-server-2025-cape"],
            web_settings(),
            uefi_server,
            seed,
            ovmf_vars=uefi_vars,
            swtpm_socket=None,
        )
        uefi_joined = " ".join(uefi)
        self.assertEqual(uefi[uefi.index("-machine") + 1], "q35,accel=kvm")
        self.assertIn(f"if=pflash,format=raw,readonly=on,file={cape_windows.OVMF_CODE}", uefi)
        self.assertNotIn("OVMF_CODE_4M.secboot.fd", uefi_joined)
        self.assertNotIn("smm=on", uefi_joined)
        self.assertNotIn("cfi.pflash01", uefi_joined)

        invalid = dict(self.image_client, firmware="bios")
        with self.assertRaises(ValueError):
            qemu_command(
                job_dir,
                self.profiles["windows-11-cape"],
                web_settings(),
                invalid,
                seed,
                ovmf_vars=ovmf_vars,
                swtpm_socket=swtpm_socket,
            )

    def test_prepare_job_creates_overlay_seed_vm_json_and_returns_bridge_desktop(self):
        work = self.base / "work"
        work.mkdir()
        template = self.base / "OVMF_VARS.ms.fd"
        template.write_bytes(b"vars template")
        entry = synthetic_entry()
        sample = b"sample bytes"
        free = SimpleNamespace(total=10**12, used=0, free=10**12)

        with (
            patch.object(cape_windows, "ROOT", self.root),
            patch.object(cape_windows, "OVMF_VARS_SECBOOT", template),
            patch("cape_windows.subprocess.run") as run,
            patch("cape_windows.shutil.disk_usage", return_value=free),
        ):
            run.return_value = MagicMock(returncode=0)
            desktop = prepare_job(
                "sample.bin",
                sample,
                entry,
                "c4live-example",
                work=work,
                config=self.config,
                profiles=self.profiles,
            )

        job_dir = work / "windows-guest"
        self.assertEqual((work / "input" / "sample.bin").read_bytes(), sample)
        vm = json.loads((work / "vm.json").read_text(encoding="utf-8"))
        self.assertIsInstance(vm, list)
        self.assertEqual(vm[0], "qemu-system-x86_64")
        self.assertIn(f"unix:{job_dir}/display", vm)
        self.assertIn(f"file={job_dir}/overlay.qcow2,if=virtio,format=qcow2", vm)
        self.assertEqual((job_dir / "seed.iso"), work / "windows-guest" / "seed.iso")
        vars_path = job_dir / "OVMF_VARS.fd"
        self.assertEqual(vars_path.read_bytes(), b"vars template")
        self.assertEqual(stat.S_IMODE(vars_path.stat().st_mode), 0o600)

        calls = [call.args[0] for call in run.call_args_list]
        qemu_img = next(argv for argv in calls if argv[0] == "qemu-img")
        self.assertEqual(
            qemu_img,
            [
                "qemu-img",
                "create",
                "-f",
                "qcow2",
                "-F",
                "qcow2",
                "-b",
                str(self.root / "client.qcow2"),
                str(job_dir / "overlay.qcow2"),
            ],
        )
        genisoimage = next(argv for argv in calls if argv[0] == "genisoimage")
        self.assertEqual(genisoimage[0:4], ["genisoimage", "-quiet", "-output", str(job_dir / "seed.iso")])
        self.assertEqual(genisoimage[4:9], ["-volid", "C4SEED", "-joliet", "-rock", genisoimage[8]])
        self.assertTrue(genisoimage[8].endswith("c4.json"))
        self.assertFalse(Path(genisoimage[8]).exists())

        self.assertEqual(
            desktop,
            {
                "display": str(job_dir / "display"),
                "ip": "192.168.119.2",
                "capture_ip": "10.0.2.15",
                "http_ports": [80],
                "platform": "windows",
            },
        )

    def test_prepare_job_rejects_insufficient_space_and_profile_mismatch(self):
        work = self.base / "work"
        work.mkdir()
        entry = synthetic_entry()
        disk_gib = self.image_client["disk_gib"]
        threshold = (disk_gib + 8) * 1024**3
        with (
            patch.object(cape_windows, "ROOT", self.root),
            patch("cape_windows.subprocess.run") as run,
            patch(
                "cape_windows.shutil.disk_usage",
                return_value=SimpleNamespace(total=10**12, used=0, free=threshold - 1),
            ),
        ):
            with self.assertRaisesRegex(ValueError, "Insufficient space"):
                prepare_job(
                    "sample.bin",
                    b"sample",
                    entry,
                    "c4live-example",
                    work=work,
                    config=self.config,
                    profiles=self.profiles,
                )
            run.assert_not_called()
        self.assertFalse((work / "windows-guest").exists())

        with self.assertRaises(ValueError):
            check_free_space(work, disk_gib)

        with (
            patch.object(cape_windows, "ROOT", self.root),
            patch("cape_windows.subprocess.run") as run,
            patch(
                "cape_windows.shutil.disk_usage",
                return_value=SimpleNamespace(total=10**12, used=0, free=threshold),
            ),
        ):
            for change in (
                {"platform": "linux"},
                {"profile": "missing"},
                {"profile": "windows-11-cape", "platform": "windows", "profile_pool": "linux"},
            ):
                candidate = synthetic_entry(**{k: v for k, v in change.items() if k != "profile_pool"})
                profiles = self.profiles
                if change.get("profile_pool") == "linux":
                    profiles = dict(self.profiles)
                    profiles["windows-11-cape"] = SimpleNamespace(
                        id="windows-11-cape", pool="linux", image="client", network="web"
                    )
                with self.subTest(change=change), self.assertRaises(ValueError):
                    prepare_job(
                        "sample.bin",
                        b"sample",
                        candidate,
                        "c4live-example",
                        work=work,
                        config=self.config,
                        profiles=profiles,
                    )
            run.assert_not_called()

    def test_prepare_job_cleans_stale_state_and_failure(self):
        work = self.base / "work"
        work.mkdir()
        stale = work / "windows-guest"
        stale.mkdir()
        (stale / "stale.txt").write_text("old", encoding="utf-8")
        template = self.base / "OVMF_VARS.ms.fd"
        template.write_bytes(b"vars template")
        free = SimpleNamespace(total=10**12, used=0, free=10**12)
        entry = synthetic_entry()

        def fail_genisoimage(argv, *args, **kwargs):
            if argv[0] == "genisoimage":
                raise subprocess.CalledProcessError(1, argv)
            return MagicMock(returncode=0)

        with (
            patch.object(cape_windows, "ROOT", self.root),
            patch.object(cape_windows, "OVMF_VARS_SECBOOT", template),
            patch("cape_windows.subprocess.run", side_effect=fail_genisoimage),
            patch("cape_windows.shutil.disk_usage", return_value=free),
        ):
            with self.assertRaises(subprocess.CalledProcessError):
                prepare_job(
                    "sample.bin",
                    b"sample",
                    entry,
                    "c4live-example",
                    work=work,
                    config=self.config,
                    profiles=self.profiles,
                )
        self.assertFalse(stale.exists())
        self.assertFalse((work / "input" / "sample.bin").exists())

    def test_swtpm_lifecycle_and_cleanup_remove_all_work_state(self):
        job_dir = self.base / "job"
        job_dir.mkdir()
        process = MagicMock()
        process.wait.return_value = 0
        with patch("cape_windows.subprocess.Popen", return_value=process) as popen:
            result = start_swtpm(job_dir)
        self.assertIs(result, process)
        argv = popen.call_args.args[0]
        self.assertEqual(
            argv,
            [
                "swtpm",
                "socket",
                "--tpm2",
                "--tpmstate",
                f"dir={job_dir}/tpm",
                "--ctrl",
                f"type=unixio,path={job_dir}/swtpm.sock",
                "--flags",
                "not-need-init,startup-clear",
            ],
        )
        self.assertEqual(stat.S_IMODE((job_dir / "tpm").stat().st_mode), 0o700)

        stop_swtpm(process)
        process.terminate.assert_called_once()
        process.wait.assert_called_once_with(timeout=3)
        process.kill.assert_not_called()

        stubborn = MagicMock()
        stubborn.wait.side_effect = [subprocess.TimeoutExpired("swtpm", 3), 0]
        stop_swtpm(stubborn)
        stubborn.terminate.assert_called_once()
        stubborn.kill.assert_called_once()
        self.assertEqual(stubborn.wait.call_count, 2)

        work = self.base / "work"
        (work / "input").mkdir(parents=True)
        (work / "input" / "sample.bin").write_bytes(b"data")
        (work / "windows-guest").mkdir()
        (work / "windows-guest" / "vm.json").write_text("[]", encoding="utf-8")
        (work / "vm.json").write_text("[]", encoding="utf-8")
        (work / "link").symlink_to(work / "vm.json")
        cleanup_work(work)
        self.assertTrue(work.is_dir())
        self.assertEqual(list(work.iterdir()), [])

    def test_make_seed_builds_iso_and_removes_temporary_json(self):
        job_dir = self.base / "job"
        job_dir.mkdir()
        payload = {"machine": "win11"}
        seen = {}

        def capture(argv, *args, **kwargs):
            seen["json"] = json.loads(Path(argv[8]).read_text(encoding="utf-8"))
            return MagicMock(returncode=0)

        with patch("cape_windows.subprocess.run", side_effect=capture) as run:
            seed = make_seed(job_dir, payload)
        self.assertEqual(seed, job_dir / "seed.iso")
        argv = run.call_args.args[0]
        self.assertEqual(argv[0:4], ["genisoimage", "-quiet", "-output", str(job_dir / "seed.iso")])
        self.assertEqual(argv[4], "-volid")
        self.assertEqual(argv[5], "C4SEED")
        self.assertEqual(argv[6:8], ["-joliet", "-rock"])
        self.assertEqual(seen["json"], payload)
        self.assertFalse(Path(argv[8]).exists())

    def test_verify_guest_images_rejects_stale_revision_missing_manifest_and_mismatched_sha(self):
        verify_guest_images(self.config, self.root, REVISION)
        with self.assertRaises(ValueError):
            verify_guest_images(self.config, self.root, "stale-revision")
        changed = deepcopy(self.config)
        changed["cape"]["managed"]["windows"]["images"]["client"]["sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            verify_guest_images(changed, self.root, REVISION)
        (self.root / ".verified.json").unlink()
        with self.assertRaises(ValueError):
            verify_guest_images(self.config, self.root, REVISION)
        root_missing = self.root / "missing"
        with self.assertRaises(ValueError):
            verify_guest_images(self.config, root_missing, REVISION)


    def test_snapshot_and_restore_qemu_commands_share_topology(self):
        job_dir = self.base / "job"
        seed = job_dir / "seed.iso"
        ovmf_vars = job_dir / "OVMF_VARS.fd"
        swtpm_socket = job_dir / "swtpm.sock"
        display = job_dir / "display"
        capture = job_dir / "dump.pcap"
        snapshot_state = self.base / "snapshot" / "state.bin"
        profile = self.profiles["windows-11-cape"]
        settings = web_settings()

        build = qemu_command(
            job_dir,
            profile,
            settings,
            self.image_client,
            seed,
            ovmf_vars=ovmf_vars,
            swtpm_socket=swtpm_socket,
            display=display,
            capture=capture,
            qmp=job_dir / "qmp.sock",
        )
        restore = qemu_command(
            job_dir,
            profile,
            settings,
            self.image_client,
            seed,
            ovmf_vars=ovmf_vars,
            swtpm_socket=swtpm_socket,
            display=display,
            capture=capture,
            incoming=snapshot_state,
        )

        def without(command, flags):
            result = []
            skip = False
            for item in command:
                if skip:
                    skip = False
                    continue
                if item in flags:
                    skip = True
                    continue
                result.append(item)
            return result

        self.assertEqual(without(build, {"-qmp"}), without(restore, {"-incoming"}))
        self.assertEqual(build[build.index("-qmp") + 1],
                         f"unix:{job_dir}/qmp.sock,server=on,wait=off")
        self.assertNotIn("-incoming", build)
        self.assertEqual(restore[restore.index("-incoming") + 1], incoming_uri(snapshot_state))
        self.assertNotIn("-qmp", restore)
        self.assertEqual(build[build.index("-vnc") + 1], f"unix:{display}")
        self.assertIn(f"file={capture}", " ".join(build))
        self.assertIn(f"file={capture}", " ".join(restore))

        default = qemu_command(
            job_dir,
            profile,
            settings,
            self.image_client,
            seed,
            ovmf_vars=ovmf_vars,
            swtpm_socket=swtpm_socket,
        )
        self.assertIn(f"unix:{job_dir}/display", default)
        self.assertIn(f"filter-dump,id=pcap,netdev=web,file={job_dir}/dump.pcap", default)
        self.assertNotIn("-qmp", default)
        self.assertNotIn("-incoming", default)

    def test_ensure_snapshot_returns_none_for_unusable_store_or_insufficient_space(self):
        entry = synthetic_entry()
        settings = web_settings()
        missing = self.base / "missing-vms"
        with (
            patch("cape_windows.snapshot_inputs") as snapshot_inputs,
            patch("cape_windows.build_snapshot") as build,
            patch.object(cape_snapshots, "TPM_SNAPSHOTS_ENABLED", True),
        ):
            self.assertIsNone(asyncio.run(ensure_snapshot(
                entry, settings, config=self.config, profiles=self.profiles,
                root=self.root, work=self.base / "work", snapshots_root=missing,
            )))
            snapshot_inputs.assert_not_called()
            build.assert_not_called()

        public = self.base / "vms"
        public.mkdir()
        public.chmod(0o755)
        with (
            patch("cape_windows.snapshot_inputs") as snapshot_inputs,
            patch("cape_windows.build_snapshot") as build,
            patch.object(cape_snapshots, "TPM_SNAPSHOTS_ENABLED", True),
        ):
            self.assertIsNone(asyncio.run(ensure_snapshot(
                entry, settings, config=self.config, profiles=self.profiles,
                root=self.root, work=self.base / "work", snapshots_root=public,
            )))
            snapshot_inputs.assert_not_called()
            build.assert_not_called()
        public.chmod(0o700)

        with (
            patch("cape_windows.snapshot_inputs") as snapshot_inputs,
            patch("cape_windows.build_snapshot") as build,
            patch("cape_windows.check_snapshot_space", return_value=False),
            patch.object(cape_snapshots, "TPM_SNAPSHOTS_ENABLED", True),
        ):
            self.assertIsNone(asyncio.run(ensure_snapshot(
                entry, settings, config=self.config, profiles=self.profiles,
                root=self.root, work=self.base / "work", snapshots_root=public,
            )))
            snapshot_inputs.assert_not_called()
            build.assert_not_called()

        with (
            patch("cape_windows.snapshot_inputs") as snapshot_inputs,
            patch("cape_windows.build_snapshot") as build,
            patch("cape_windows.check_snapshot_space", return_value=True),
            patch.object(cape_snapshots, "TPM_SNAPSHOTS_ENABLED", False),
        ):
            self.assertIsNone(asyncio.run(ensure_snapshot(
                entry, settings, config=self.config, profiles=self.profiles,
                root=self.root, work=self.base / "work", snapshots_root=public,
            )))
            snapshot_inputs.assert_not_called()
            build.assert_not_called()

    def test_ensure_snapshot_logs_generic_reason_for_cold_boot_fallback(self):
        settings = web_settings()
        entry = synthetic_entry()
        missing = self.base / "missing-vms"
        store = self.base / "vms"
        store.mkdir()
        store.chmod(0o700)

        cases = []
        with (
            patch("cape_windows.snapshot_inputs") as snapshot_inputs,
            patch("cape_windows.build_snapshot") as build,
            patch.object(cape_snapshots, "TPM_SNAPSHOTS_ENABLED", False),
        ):
            stderr = StringIO()
            with redirect_stderr(stderr):
                result = asyncio.run(ensure_snapshot(
                    entry, settings, config=self.config, profiles=self.profiles,
                    root=self.root, work=self.base / "work", snapshots_root=store,
                ))
            self.assertIsNone(result)
            cases.append(("TPM snapshots disabled", stderr.getvalue()))
            snapshot_inputs.assert_not_called()
            build.assert_not_called()

        with (
            patch("cape_windows.snapshot_inputs") as snapshot_inputs,
            patch("cape_windows.build_snapshot") as build,
            patch.object(cape_snapshots, "TPM_SNAPSHOTS_ENABLED", True),
        ):
            stderr = StringIO()
            with redirect_stderr(stderr):
                result = asyncio.run(ensure_snapshot(
                    entry, settings, config=self.config, profiles=self.profiles,
                    root=self.root, work=self.base / "work", snapshots_root=missing,
                ))
            self.assertIsNone(result)
            cases.append(("snapshot store unavailable", stderr.getvalue()))
            snapshot_inputs.assert_not_called()
            build.assert_not_called()

        with (
            patch("cape_windows.snapshot_inputs") as snapshot_inputs,
            patch("cape_windows.build_snapshot") as build,
            patch("cape_windows.check_snapshot_space", return_value=False),
            patch.object(cape_snapshots, "TPM_SNAPSHOTS_ENABLED", True),
        ):
            stderr = StringIO()
            with redirect_stderr(stderr):
                result = asyncio.run(ensure_snapshot(
                    entry, settings, config=self.config, profiles=self.profiles,
                    root=self.root, work=self.base / "work", snapshots_root=store,
                ))
            self.assertIsNone(result)
            cases.append(("insufficient snapshot space", stderr.getvalue()))
            snapshot_inputs.assert_not_called()
            build.assert_not_called()

        for reason, output in cases:
            with self.subTest(reason=reason):
                lines = output.strip().splitlines()
                self.assertEqual(len(lines), 1)
                self.assertIn("Windows snapshot fallback", lines[0])
                self.assertIn(reason, lines[0])
                self.assertIn("cold boot", lines[0])
                self.assertNotIn(str(self.base), lines[0])
                self.assertNotIn("AAAAA", lines[0])
                self.assertNotIn("/vms", lines[0])

    def test_ensure_snapshot_reports_preparing_and_builds_without_sample(self):
        snapshots_root = self.base / "vms"
        snapshots_root.mkdir()
        snapshots_root.chmod(0o700)
        inputs = {
            "schema": 1,
            "catalog_revision": REVISION,
            "host": "host",
            "tools": {"qemu": "qemu", "swtpm": "swtpm"},
            "ovmf": {},
            "image": {"name": "client"},
            "seed": "seed",
            "network": "web",
            "vcpus": 2,
            "memory_mib": 4096,
            "resolution": "1280x720",
        }
        key = snapshot_key(inputs)
        entry = synthetic_entry()
        settings = web_settings()
        events = []

        async def progress(task, phase):
            events.append(("progress", task, phase))

        async def fake_build(entry_arg, settings_arg, **kwargs):
            events.append(("build", entry_arg["id"], kwargs))
            return key

        with (
            patch("cape_windows.snapshot_inputs", return_value=inputs),
            patch("cape_windows.check_snapshot_space", return_value=True),
            patch.object(cape_snapshots, "TPM_SNAPSHOTS_ENABLED", True),
            patch("cape_windows.build_snapshot", side_effect=fake_build) as build,
        ):
            result = asyncio.run(ensure_snapshot(
                entry, settings, progress=progress, config=self.config, profiles=self.profiles,
                root=self.root, work=self.base / "work", snapshots_root=snapshots_root,
                timeout=12,
            ))

        self.assertEqual(result, key)
        self.assertEqual(events[0], ("progress", None, "preparing"))
        self.assertEqual(events[1][0], "build")
        build.assert_awaited_once()
        self.assertEqual(build.call_args.args, (entry, settings))
        self.assertEqual(build.call_args.kwargs["timeout"], 12)
        self.assertEqual(build.call_args.kwargs["snapshots_root"], snapshots_root)
        self.assertEqual(build.call_args.kwargs["work"], self.base / "work")

        staging = self.base / "existing-stage"
        staging.mkdir()
        (staging / "disk.qcow2").write_bytes(b"disk")
        (staging / "state.bin").write_bytes(b"state")
        commit_snapshot(staging, snapshots_root, key, inputs)
        events.clear()
        with (
            patch("cape_windows.snapshot_inputs", return_value=inputs),
            patch("cape_windows.check_snapshot_space", return_value=True),
            patch.object(cape_snapshots, "TPM_SNAPSHOTS_ENABLED", True),
            patch("cape_windows.build_snapshot") as build,
        ):
            again = asyncio.run(ensure_snapshot(
                entry, settings, progress=progress, config=self.config, profiles=self.profiles,
                root=self.root, work=self.base / "work", snapshots_root=snapshots_root,
            ))
        self.assertEqual(again, key)
        self.assertEqual(events, [])
        build.assert_not_called()

    def test_build_snapshot_commits_frozen_layout_and_cleans_staging(self):
        snapshots_root = self.base / "vms"
        snapshots_root.mkdir()
        snapshots_root.chmod(0o700)
        work = self.base / "work"
        work.mkdir()
        template = self.base / "OVMF_VARS.ms.fd"
        template.write_bytes(b"vars template")
        inputs = {
            "schema": 1,
            "catalog_revision": REVISION,
            "host": "host",
            "tools": {"qemu": "qemu", "swtpm": "swtpm"},
            "ovmf": {},
            "image": {"name": "client"},
            "seed": "seed",
            "network": "web",
            "vcpus": 2,
            "memory_mib": 4096,
            "resolution": "1280x720",
        }
        key = snapshot_key(inputs)
        events = []
        commands = []
        process = MagicMock()
        process.returncode = None
        process.wait = unittest.mock.AsyncMock(return_value=0)
        swtpm = MagicMock()

        class FakeQMP:
            def __init__(self, path):
                events.append(("qmp", Path(path)))

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def save_state(self, path):
                events.append(("save", Path(path)))
                Path(path).write_bytes(b"state stream")

            async def quit(self):
                events.append(("quit",))

        def fake_start(job_dir):
            events.append(("swtpm", Path(job_dir)))
            tpm = Path(job_dir) / "tpm"
            tpm.mkdir(mode=0o700)
            (tpm / "tpm2-00.permall").write_bytes(b"tpm state")
            return swtpm

        def fake_run(argv, *args, **kwargs):
            events.append(("run", argv[0]))
            if argv[0] == "qemu-img":
                Path(argv[-1]).write_bytes(b"overlay disk")
            elif argv[0] == "genisoimage":
                Path(argv[3]).write_bytes(b"seed iso")
            return MagicMock(returncode=0)

        async def fake_spawn(*argv, **kwargs):
            commands.append(list(argv))
            return process

        async def fake_ready(*args, **kwargs):
            events.append(("ready", args, kwargs))

        with (
            patch.object(cape_windows, "OVMF_VARS_SECBOOT", template),
            patch.object(cape_windows, "start_swtpm", side_effect=fake_start),
            patch.object(cape_windows, "stop_swtpm") as stop_swtpm,
            patch("cape_windows.subprocess.run", side_effect=fake_run),
            patch("cape_windows.asyncio.create_subprocess_exec", side_effect=fake_spawn),
            patch("cape_windows.wait_guest_ready", side_effect=fake_ready),
            patch("cape_windows.QMP", FakeQMP),
            patch("cape_windows.snapshot_inputs", return_value=inputs),
            patch("cape_windows.check_snapshot_space", return_value=True),
            patch.object(cape_snapshots, "TPM_SNAPSHOTS_ENABLED", True),
        ):
            result = asyncio.run(build_snapshot(
                synthetic_entry(), web_settings(), config=self.config, profiles=self.profiles,
                revision=REVISION, root=self.root, work=work, snapshots_root=snapshots_root,
                timeout=30,
            ))

        self.assertEqual(result, key)
        manifest = verify_snapshot(key, snapshots_root, verify_hashes=True)
        self.assertEqual(
            set(manifest["files"]),
            {"disk.qcow2", "state.bin", "ovmf_vars.fd", "tpm/tpm2-00.permall"},
        )
        snapshot = snapshot_path(key, snapshots_root)
        self.assertEqual((snapshot / "disk.qcow2").read_bytes(), b"overlay disk")
        self.assertEqual((snapshot / "state.bin").read_bytes(), b"state stream")
        self.assertEqual((snapshot / "ovmf_vars.fd").read_bytes(), b"vars template")
        self.assertEqual((snapshot / "tpm" / "tpm2-00.permall").read_bytes(), b"tpm state")
        self.assertEqual([path.name for path in snapshots_root.iterdir()], [key])
        stop_swtpm.assert_called_once_with(swtpm)
        self.assertEqual(len(commands), 1)
        command = commands[0]
        self.assertIn("-qmp", command)
        self.assertTrue(command[command.index("-qmp") + 1].endswith("/qmp.sock,server=on,wait=off"))
        self.assertNotIn("-incoming", command)
        ready = next(event[1] for event in events if event[0] == "ready")
        self.assertEqual(ready[0], "192.168.119.2")
        self.assertEqual(ready[1], cape_windows.AGENT_PORT)
        display = ready[2]
        self.assertEqual(display.name, "display")
        self.assertEqual(display.parent.name, "build")
        self.assertEqual(command[command.index("-vnc") + 1], f"unix:{display}")
        self.assertEqual(process.terminate.call_count, 0)
        self.assertTrue(any(kind == "save" for kind, *_ in events))
        self.assertIn(("quit",), events)

    def test_build_snapshot_cancellation_kills_processes_and_removes_staging(self):
        snapshots_root = self.base / "vms"
        snapshots_root.mkdir()
        snapshots_root.chmod(0o700)
        work = self.base / "work"
        work.mkdir()
        template = self.base / "OVMF_VARS.ms.fd"
        template.write_bytes(b"vars template")
        inputs = {
            "schema": 1,
            "catalog_revision": REVISION,
            "host": "host",
            "tools": {"qemu": "qemu", "swtpm": "swtpm"},
            "ovmf": {},
            "image": {"name": "client"},
            "seed": "seed",
            "network": "web",
            "vcpus": 2,
            "memory_mib": 4096,
            "resolution": "1280x720",
        }
        key = snapshot_key(inputs)
        swtpm = MagicMock()
        started = asyncio.Event()
        killed = asyncio.Event()

        class FakeProcess:
            returncode = None

            def __init__(self):
                self.terminated = False
                self.killed_process = False

            def terminate(self):
                self.terminated = True

            def kill(self):
                self.killed_process = True
                killed.set()

            async def wait(self):
                await killed.wait()
                self.returncode = -9
                return self.returncode

        process = FakeProcess()

        def fake_start(job_dir):
            tpm = Path(job_dir) / "tpm"
            tpm.mkdir(mode=0o700)
            (tpm / "state").write_bytes(b"tpm")
            return swtpm

        def fake_run(argv, *args, **kwargs):
            if argv[0] == "qemu-img":
                Path(argv[-1]).write_bytes(b"overlay")
            return MagicMock(returncode=0)

        async def fake_spawn(*argv, **kwargs):
            return process

        async def hang(*args, **kwargs):
            started.set()
            await asyncio.Event().wait()

        async def scenario():
            with (
                patch.object(cape_windows, "OVMF_VARS_SECBOOT", template),
                patch.object(cape_windows, "start_swtpm", side_effect=fake_start),
                patch.object(cape_windows, "stop_swtpm") as stop_swtpm,
                patch("cape_windows.subprocess.run", side_effect=fake_run),
                patch("cape_windows.asyncio.create_subprocess_exec", side_effect=fake_spawn),
                patch("cape_windows.wait_guest_ready", side_effect=hang),
                patch("cape_windows.snapshot_inputs", return_value=inputs),
                patch("cape_windows.check_snapshot_space", return_value=True),
                patch.object(cape_snapshots, "TPM_SNAPSHOTS_ENABLED", True),
                patch.object(cape_windows, "PROCESS_STOP_TIMEOUT", 0.05),
            ):
                task = asyncio.create_task(build_snapshot(
                    synthetic_entry(), web_settings(), config=self.config, profiles=self.profiles,
                    revision=REVISION, root=self.root, work=work, snapshots_root=snapshots_root,
                    timeout=30,
                ))
                await started.wait()
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                stop_swtpm.assert_called_once_with(swtpm)

        asyncio.run(scenario())
        self.assertTrue(process.terminated)
        self.assertTrue(process.killed_process)
        self.assertEqual(list(snapshots_root.iterdir()), [])

    def test_prepare_job_restores_snapshot_with_fresh_overlay_vars_tpm_and_incoming_state(self):
        snapshots_root = self.base / "vms"
        snapshots_root.mkdir()
        snapshots_root.chmod(0o700)
        inputs = {"fixture": "restore"}
        key = snapshot_key(inputs)
        staging = self.base / "snapshot-stage"
        staging.mkdir()
        (staging / "disk.qcow2").write_bytes(b"snapshot disk")
        (staging / "state.bin").write_bytes(b"snapshot state")
        (staging / "ovmf_vars.fd").write_bytes(b"snapshot vars")
        (staging / "tpm").mkdir()
        (staging / "tpm" / "tpm2-00.permall").write_bytes(b"snapshot tpm")
        commit_snapshot(staging, snapshots_root, key, inputs)
        snapshot = snapshot_path(key, snapshots_root)
        work = self.base / "work"
        work.mkdir()
        free = SimpleNamespace(total=10**12, used=0, free=10**12)

        with (
            patch.object(cape_windows, "ROOT", self.root),
            patch("cape_windows.snapshot_inputs", return_value=inputs),
            patch("cape_windows.subprocess.run") as run,
            patch("cape_windows.shutil.disk_usage", return_value=free),
        ):
            run.return_value = MagicMock(returncode=0)
            desktop = prepare_job(
                "sample.bin", b"sample bytes", synthetic_entry(), "c4live-example",
                work=work, config=self.config, profiles=self.profiles,
                snapshot=key, snapshots_root=snapshots_root,
            )

        job_dir = work / "windows-guest"
        vm = json.loads((work / "vm.json").read_text(encoding="utf-8"))
        self.assertEqual(vm[0], "qemu-system-x86_64")
        self.assertNotIn("-qmp", vm)
        self.assertEqual(vm[vm.index("-incoming") + 1], incoming_uri(snapshot / "state.bin"))
        self.assertIn(f"unix:{job_dir}/display", vm)
        self.assertIn(f"filter-dump,id=pcap,netdev=web,file={job_dir}/dump.pcap", vm)
        self.assertIn(f"file={job_dir}/overlay.qcow2,if=virtio,format=qcow2", vm)
        self.assertIn(f"if=pflash,format=raw,file={job_dir / 'OVMF_VARS.fd'}", vm)
        self.assertIn(f"socket,id=swtpm,path={job_dir / 'swtpm.sock'}", " ".join(vm))

        calls = [call.args[0] for call in run.call_args_list]
        qemu_img = next(argv for argv in calls if argv[0] == "qemu-img")
        self.assertEqual(
            qemu_img,
            [
                "qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b",
                str(snapshot / "disk.qcow2"), str(job_dir / "overlay.qcow2"),
            ],
        )
        genisoimage = next(argv for argv in calls if argv[0] == "genisoimage")
        self.assertEqual(genisoimage[0:4], ["genisoimage", "-quiet", "-output", str(job_dir / "seed.iso")])

        vars_path = job_dir / "OVMF_VARS.fd"
        self.assertEqual(vars_path.read_bytes(), b"snapshot vars")
        self.assertEqual(stat.S_IMODE(vars_path.stat().st_mode), 0o600)
        tpm_file = job_dir / "tpm" / "tpm2-00.permall"
        self.assertEqual(tpm_file.read_bytes(), b"snapshot tpm")
        self.assertEqual(stat.S_IMODE((job_dir / "tpm").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(tpm_file.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((snapshot / "disk.qcow2").stat().st_mode), 0o400)
        self.assertEqual((snapshot / "disk.qcow2").read_bytes(), b"snapshot disk")
        self.assertEqual(
            desktop,
            {
                "display": str(job_dir / "display"),
                "ip": "192.168.119.2",
                "capture_ip": "10.0.2.15",
                "http_ports": [80],
                "platform": "windows",
            },
        )

    def test_prepare_job_cold_boot_fallback_is_unchanged(self):
        work = self.base / "work"
        work.mkdir()
        template = self.base / "OVMF_VARS.ms.fd"
        template.write_bytes(b"vars template")
        free = SimpleNamespace(total=10**12, used=0, free=10**12)
        missing_snapshots = self.base / "missing-vms"

        with (
            patch.object(cape_windows, "ROOT", self.root),
            patch.object(cape_windows, "OVMF_VARS_SECBOOT", template),
            patch("cape_windows.subprocess.run") as run,
            patch("cape_windows.shutil.disk_usage", return_value=free),
        ):
            run.return_value = MagicMock(returncode=0)
            desktop = prepare_job(
                "sample.bin", b"sample bytes", synthetic_entry(), "c4live-example",
                work=work, config=self.config, profiles=self.profiles,
                snapshot=None, snapshots_root=missing_snapshots,
            )

        job_dir = work / "windows-guest"
        vm = json.loads((work / "vm.json").read_text(encoding="utf-8"))
        self.assertNotIn("-incoming", vm)
        self.assertNotIn("-qmp", vm)
        calls = [call.args[0] for call in run.call_args_list]
        qemu_img = next(argv for argv in calls if argv[0] == "qemu-img")
        self.assertEqual(qemu_img[qemu_img.index("-b") + 1], str(self.root / "client.qcow2"))
        vars_path = job_dir / "OVMF_VARS.fd"
        self.assertEqual(vars_path.read_bytes(), b"vars template")
        self.assertEqual(stat.S_IMODE(vars_path.stat().st_mode), 0o600)
        self.assertFalse((job_dir / "tpm").exists())
        self.assertFalse(missing_snapshots.exists())
        self.assertEqual(desktop["display"], str(job_dir / "display"))


    def test_prepare_job_rejects_snapshot_for_a_different_request(self):
        snapshots_root = self.base / "vms"
        snapshots_root.mkdir()
        snapshots_root.chmod(0o700)
        other_inputs = {"fixture": "other-request"}
        key = snapshot_key(other_inputs)
        staging = self.base / "snapshot-stage"
        staging.mkdir()
        (staging / "disk.qcow2").write_bytes(b"snapshot disk")
        (staging / "state.bin").write_bytes(b"snapshot state")
        (staging / "ovmf_vars.fd").write_bytes(b"snapshot vars")
        (staging / "tpm").mkdir()
        (staging / "tpm" / "tpm2-00.permall").write_bytes(b"snapshot tpm")
        commit_snapshot(staging, snapshots_root, key, other_inputs)
        work = self.base / "work"
        work.mkdir()
        free = SimpleNamespace(total=10**12, used=0, free=10**12)

        with (
            patch.object(cape_windows, "ROOT", self.root),
            patch("cape_windows.snapshot_inputs", return_value={"fixture": "current"}),
            patch("cape_windows.subprocess.run") as run,
            patch("cape_windows.shutil.disk_usage", return_value=free),
        ):
            with self.assertRaisesRegex(SnapshotError, "does not match"):
                prepare_job(
                    "sample.bin", b"sample bytes", synthetic_entry(), "c4live-example",
                    work=work, config=self.config, profiles=self.profiles,
                    snapshot=key, snapshots_root=snapshots_root,
                )
        run.assert_not_called()
        # A stale snapshot whose inputs do not match the request is invalidated.
        self.assertFalse(snapshot_path(key, snapshots_root).exists())
        self.assertFalse((work / "windows-guest").exists())

    def test_build_snapshot_fails_when_builder_qemu_exits_abnormally(self):
        snapshots_root = self.base / "vms"
        snapshots_root.mkdir()
        snapshots_root.chmod(0o700)
        work = self.base / "work"
        work.mkdir()
        template = self.base / "OVMF_VARS.ms.fd"
        template.write_bytes(b"vars template")
        inputs = {"fixture": "abnormal"}
        key = snapshot_key(inputs)
        swtpm = MagicMock()

        class FakeProcess:
            returncode = None

            async def wait(self):
                self.returncode = 2
                return 2

        class FakeQMP:
            def __init__(self, path):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def save_state(self, path):
                Path(path).write_bytes(b"state stream")

            async def quit(self):
                pass

        def fake_start(job_dir):
            tpm = Path(job_dir) / "tpm"
            tpm.mkdir(mode=0o700)
            (tpm / "state").write_bytes(b"tpm")
            return swtpm

        def fake_run(argv, *args, **kwargs):
            if argv[0] == "qemu-img":
                Path(argv[-1]).write_bytes(b"overlay disk")
            elif argv[0] == "genisoimage":
                Path(argv[3]).write_bytes(b"seed iso")
            return MagicMock(returncode=0)

        async def fake_spawn(*argv, **kwargs):
            return FakeProcess()

        async def fake_ready(*args, **kwargs):
            pass

        with (
            patch.object(cape_windows, "OVMF_VARS_SECBOOT", template),
            patch.object(cape_windows, "start_swtpm", side_effect=fake_start),
            patch.object(cape_windows, "stop_swtpm") as stop_swtpm,
            patch("cape_windows.subprocess.run", side_effect=fake_run),
            patch("cape_windows.asyncio.create_subprocess_exec", side_effect=fake_spawn),
            patch("cape_windows.wait_guest_ready", side_effect=fake_ready),
            patch("cape_windows.QMP", FakeQMP),
            patch("cape_windows.snapshot_inputs", return_value=inputs),
            patch("cape_windows.check_snapshot_space", return_value=True),
            patch.object(cape_snapshots, "TPM_SNAPSHOTS_ENABLED", True),
        ):
            with self.assertRaisesRegex(SnapshotError, "exited abnormally"):
                asyncio.run(build_snapshot(
                    synthetic_entry(), web_settings(), config=self.config, profiles=self.profiles,
                    revision=REVISION, root=self.root, work=work, snapshots_root=snapshots_root,
                    timeout=30,
                ))
        stop_swtpm.assert_called_once_with(swtpm)
        self.assertEqual(list(snapshots_root.iterdir()), [])

    def test_build_snapshot_fails_and_kills_qemu_when_quit_times_out(self):
        snapshots_root = self.base / "vms"
        snapshots_root.mkdir()
        snapshots_root.chmod(0o700)
        work = self.base / "work"
        work.mkdir()
        template = self.base / "OVMF_VARS.ms.fd"
        template.write_bytes(b"vars template")
        inputs = {"fixture": "quit-timeout"}
        swtpm = MagicMock()
        killed = asyncio.Event()

        class FakeProcess:
            returncode = None

            def __init__(self):
                self.terminated = False
                self.killed_process = False

            def terminate(self):
                self.terminated = True

            def kill(self):
                self.killed_process = True
                killed.set()

            async def wait(self):
                await killed.wait()
                self.returncode = -9
                return self.returncode

        process = FakeProcess()

        class FakeQMP:
            def __init__(self, path):
                pass

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def save_state(self, path):
                Path(path).write_bytes(b"state stream")

            async def quit(self):
                pass

        def fake_start(job_dir):
            tpm = Path(job_dir) / "tpm"
            tpm.mkdir(mode=0o700)
            (tpm / "state").write_bytes(b"tpm")
            return swtpm

        def fake_run(argv, *args, **kwargs):
            if argv[0] == "qemu-img":
                Path(argv[-1]).write_bytes(b"overlay disk")
            elif argv[0] == "genisoimage":
                Path(argv[3]).write_bytes(b"seed iso")
            return MagicMock(returncode=0)

        async def fake_spawn(*argv, **kwargs):
            return process

        async def fake_ready(*args, **kwargs):
            pass

        async def scenario():
            with (
                patch.object(cape_windows, "OVMF_VARS_SECBOOT", template),
                patch.object(cape_windows, "start_swtpm", side_effect=fake_start),
                patch.object(cape_windows, "stop_swtpm"),
                patch("cape_windows.subprocess.run", side_effect=fake_run),
                patch("cape_windows.asyncio.create_subprocess_exec", side_effect=fake_spawn),
                patch("cape_windows.wait_guest_ready", side_effect=fake_ready),
                patch("cape_windows.QMP", FakeQMP),
                patch("cape_windows.snapshot_inputs", return_value=inputs),
                patch("cape_windows.check_snapshot_space", return_value=True),
                patch.object(cape_snapshots, "TPM_SNAPSHOTS_ENABLED", True),
                patch.object(cape_windows, "PROCESS_QUIT_TIMEOUT", 0.02),
                patch.object(cape_windows, "PROCESS_STOP_TIMEOUT", 0.02),
            ):
                with self.assertRaisesRegex(SnapshotError, "exited abnormally"):
                    await build_snapshot(
                        synthetic_entry(), web_settings(), config=self.config,
                        profiles=self.profiles, revision=REVISION, root=self.root,
                        work=work, snapshots_root=snapshots_root, timeout=30,
                    )

        asyncio.run(scenario())
        self.assertTrue(process.terminated)
        self.assertTrue(process.killed_process)
        self.assertEqual(list(snapshots_root.iterdir()), [])

    def test_wait_guest_ready_retries_tcp_and_display_then_settles(self):
        display = self.base / "display"

        async def scenario():
            attempts = {"tcp": 0}
            events = []
            sleeps = []
            writers = []

            def writer():
                item = SimpleNamespace(close=MagicMock(), wait_closed=unittest.mock.AsyncMock())
                writers.append(item)
                return item

            async def fake_tcp(host, port):
                attempts["tcp"] += 1
                events.append(("tcp", host, port))
                if attempts["tcp"] == 1:
                    raise OSError("refused")
                return MagicMock(), writer()

            async def fake_unix(path):
                events.append(("display", str(path)))
                return MagicMock(), writer()

            async def fake_sleep(delay):
                sleeps.append(delay)

            with (
                patch("cape_windows.asyncio.open_connection", side_effect=fake_tcp),
                patch("cape_windows.asyncio.open_unix_connection", side_effect=fake_unix),
                patch("cape_windows.asyncio.sleep", side_effect=fake_sleep),
            ):
                await cape_windows.wait_guest_ready(
                    "192.168.119.2", 8000, display, 5, poll=0.5, settle=2.0
                )
            self.assertEqual(events[0], ("tcp", "192.168.119.2", 8000))
            self.assertEqual(events[1][0], "tcp")
            self.assertEqual(events[2], ("display", str(display)))
            self.assertEqual(sleeps, [0.5, 2.0])

        asyncio.run(scenario())

        async def timeout_scenario():
            async def refuse(*args, **kwargs):
                raise OSError("refused")

            with patch("cape_windows.asyncio.open_connection", side_effect=refuse):
                with self.assertRaises(TimeoutError):
                    await cape_windows.wait_guest_ready(
                        "192.168.119.2", 8000, display, 0.03, poll=0.01, settle=0
                    )

        asyncio.run(timeout_scenario())


if __name__ == "__main__":
    unittest.main()
