from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import cape_snapshots
from cape_snapshots import (
    MANIFEST,
    SCHEMA,
    SNAPSHOT_MARGIN_MIB,
    SNAPSHOT_ROOT,
    SnapshotError,
    STAGING_PREFIX,
    TPM_SNAPSHOTS_ENABLED,
    check_snapshot_space,
    cleanup_staging,
    commit_snapshot,
    host_fingerprint,
    invalidate_snapshot,
    ovmf_digests,
    snapshot_inputs,
    snapshot_key,
    snapshot_path,
    tool_versions,
    usable_snapshot_root,
    verify_snapshot,
)
from environments import CONFIG


def synthetic_config():
    config = deepcopy(CONFIG)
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
            "windows": {
                "license": {
                    "key": "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE",
                    "kms": "kms.example.test:1688",
                    "activate": True,
                },
                "images": {
                    "server": {
                        "path": "/app/windows/server.qcow2",
                        "sha256": sha256(b"server image bytes").hexdigest(),
                        "kind": "server",
                        "firmware": "uefi",
                        "secure_boot": False,
                        "tpm": False,
                        "disk_gib": 64,
                    },
                    "client": {
                        "path": "/app/windows/client.qcow2",
                        "sha256": sha256(b"client image bytes!").hexdigest(),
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
                        "vcpus": [2],
                        "memory_mib": [4096],
                        "resolution": ["1280x720"],
                        "duration": [120],
                        "boot_timeout": 600,
                        "network": "web",
                    },
                },
            },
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
                "run": {"network": ["web"], "duration": [120]},
            }
        ],
        "deadline_seconds": 900,
        "poll_seconds": 5,
        "report_mib": 16,
    }
    config["linux"]["guest_cidr"] = "10.0.2.0/24"
    return config


def settings(**overrides):
    value = {
        "vcpus": 2,
        "memory_mib": 4096,
        "resolution": "1280x720",
        "duration": 120,
        "network": "web",
    }
    value.update(overrides)
    return value


def entry(profile="windows-11-cape"):
    return {"id": "windows-11", "machine": "win11", "profile": profile}


HOST = "host-fingerprint-a"
TOOLS = {"qemu": "QEMU 8.2.2", "swtpm": "TPM 0.8.0"}
OVMF = {"code": "a" * 64, "code_secboot": "b" * 64, "vars": "c" * 64, "vars_secboot": "d" * 64}
SEED_DIGEST = "e" * 64


def inputs_for(config, profile="windows-11-cape", host=HOST, tools=None, ovmf=None,
               seed=SEED_DIGEST, revision="rev1", **setting_overrides):
    return snapshot_inputs(
        entry(profile),
        settings(**setting_overrides),
        config=config,
        revision=revision,
        host=host,
        tools=dict(TOOLS if tools is None else tools),
        ovmf=dict(OVMF if ovmf is None else ovmf),
        seed=seed,
        root=Path("/app/windows"),
    )


def commit_fixture(root, config=None, **kwargs):
    config = synthetic_config() if config is None else config
    inputs = inputs_for(config, **kwargs)
    key = snapshot_key(inputs)
    staging = Path(root) / f"{STAGING_PREFIX}fixture"
    staging.mkdir(parents=True)
    (staging / "disk.qcow2").write_bytes(b"frozen disk bytes")
    (staging / "state.bin").write_bytes(b"frozen memory state")
    (staging / "ovmf_vars.fd").write_bytes(b"vars")
    tpm = staging / "tpm"
    tpm.mkdir()
    (tpm / "tpm2-00.permall").write_bytes(b"tpm state")
    manifest = commit_snapshot(staging, Path(root), key, inputs)
    return key, inputs, manifest


class HostAndToolTests(unittest.TestCase):
    def test_host_fingerprint_is_stable_across_cpu_flag_order_and_duplicates(self):
        with TemporaryDirectory() as directory:
            cpu = Path(directory) / "cpuinfo"
            release = Path(directory) / "osrelease"
            kvm = Path(directory) / "kvm-version"
            cpu.write_text(
                "processor\t: 0\nmodel name\t: Test CPU\nflags\t: fpu sse sse2\n\n"
                "processor\t: 1\nmodel name\t: Test CPU\nflags\t: sse2 avx fpu\n",
                encoding="utf-8",
            )
            release.write_text("6.8.0-test\n", encoding="utf-8")
            kvm.write_text("6.8.12\n", encoding="utf-8")
            first = host_fingerprint(cpu, release, kvm)
            self.assertRegex(first, r"^[0-9a-f]{64}$")

            cpu.write_text(
                "processor\t: 0\nmodel name\t: Test CPU\nflags\t: avx sse2 fpu sse fpu\n",
                encoding="utf-8",
            )
            self.assertEqual(host_fingerprint(cpu, release, kvm), first)

            release.write_text("6.9.0-test\n", encoding="utf-8")
            self.assertNotEqual(host_fingerprint(cpu, release, kvm), first)

            release.write_text("6.8.0-test\n", encoding="utf-8")
            kvm.write_text("6.8.13\n", encoding="utf-8")
            self.assertNotEqual(host_fingerprint(cpu, release, kvm), first)

            kvm.unlink()
            missing_kvm = host_fingerprint(cpu, release, kvm)
            self.assertRegex(missing_kvm, r"^[0-9a-f]{64}$")
            self.assertNotEqual(missing_kvm, first)
            kvm.write_text("6.8.12\n", encoding="utf-8")

            cpu.write_text("model name\t: Other CPU\nflags\t: fpu avx sse2\n", encoding="utf-8")
            self.assertNotEqual(host_fingerprint(cpu, release, kvm), first)

    def test_tool_versions_and_ovmf_digests(self):
        calls = []

        def fake_run(command, **kwargs):
            calls.append((command, kwargs))
            version = "QEMU emulator version 8.2.2\nmore" if command[0] == "qemu-system-x86_64" else "TPM emulator version 0.8.0\n"
            return SimpleNamespace(stdout=version, stderr="", returncode=0)

        with patch("cape_snapshots.subprocess.run", side_effect=fake_run):
            versions = tool_versions()
        self.assertEqual(versions, {"qemu": "QEMU emulator version 8.2.2", "swtpm": "TPM emulator version 0.8.0"})
        self.assertEqual([call[0] for call in calls], [["qemu-system-x86_64", "--version"], ["swtpm", "--version"]])
        for _, kwargs in calls:
            self.assertTrue(kwargs["capture_output"])
            self.assertTrue(kwargs["text"])
            self.assertTrue(kwargs["check"])

        with TemporaryDirectory() as directory:
            base = Path(directory)
            paths = {}
            for name in ("code", "code_secboot", "vars", "vars_secboot"):
                path = base / f"{name}.fd"
                path.write_bytes(f"firmware-{name}".encode())
                paths[name] = path
            with (
                patch("cape_windows.OVMF_CODE", paths["code"]),
                patch("cape_windows.OVMF_CODE_SECBOOT", paths["code_secboot"]),
                patch("cape_windows.OVMF_VARS", paths["vars"]),
                patch("cape_windows.OVMF_VARS_SECBOOT", paths["vars_secboot"]),
            ):
                digests = ovmf_digests()
            self.assertEqual(
                digests,
                {
                    "code": sha256(b"firmware-code").hexdigest(),
                    "code_secboot": sha256(b"firmware-code_secboot").hexdigest(),
                    "vars": sha256(b"firmware-vars").hexdigest(),
                    "vars_secboot": sha256(b"firmware-vars_secboot").hexdigest(),
                },
            )

            paths["code"].unlink()
            with (
                patch("cape_windows.OVMF_CODE", paths["code"]),
                patch("cape_windows.OVMF_CODE_SECBOOT", paths["code_secboot"]),
                patch("cape_windows.OVMF_VARS", paths["vars"]),
                patch("cape_windows.OVMF_VARS_SECBOOT", paths["vars_secboot"]),
            ):
                with self.assertRaises(SnapshotError):
                    ovmf_digests()

    def test_snapshot_key_changes_for_every_input(self):
        config = synthetic_config()
        baseline = inputs_for(config)
        baseline_key = snapshot_key(baseline)
        self.assertEqual(baseline_key, snapshot_key(deepcopy(baseline)))
        self.assertEqual(len(baseline_key), 64)

        changed_configs = []
        image_config = synthetic_config()
        image_config["cape"]["managed"]["windows"]["images"]["client"]["sha256"] = "0" * 64
        changed_configs.append(image_config)

        candidates = {
            "catalog revision": inputs_for(config, revision="rev2"),
            "host": inputs_for(config, host="host-b"),
            "tools": inputs_for(config, tools={"qemu": "QEMU 8.3.0", "swtpm": "TPM 0.8.0"}),
            "ovmf": inputs_for(config, ovmf=OVMF | {"code": "f" * 64}),
            "image": inputs_for(changed_configs[0]),
            "seed": inputs_for(config, seed="f" * 64),
            "network": inputs_for(config, network="offline"),
            "vcpus": inputs_for(config, vcpus=4),
            "memory": inputs_for(config, memory_mib=8192),
            "resolution": inputs_for(config, resolution="1920x1080"),
        }
        for name, changed in candidates.items():
            with self.subTest(name):
                self.assertNotEqual(snapshot_key(changed), baseline_key)

        self.assertEqual(snapshot_key(inputs_for(config, duration=300)), baseline_key)
        self.assertEqual(
            set(baseline),
            {"schema", "catalog_revision", "host", "tools", "ovmf", "image", "seed",
             "network", "vcpus", "memory_mib", "resolution"},
        )
        self.assertEqual(baseline["schema"], SCHEMA)

    def test_snapshot_inputs_computes_seed_digest_from_seed_payload(self):
        config = synthetic_config()
        with (
            patch("cape_windows.seed_payload", return_value={"machine": "win11"}) as payload,
        ):
            first = snapshot_inputs(
                entry(), settings(), config=config, revision="rev1", host=HOST,
                tools=TOOLS, ovmf=OVMF, root=Path("/app/windows"),
            )
        payload.assert_called_once()
        expected = sha256(json.dumps({"machine": "win11"}, sort_keys=True,
                                     separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
        self.assertEqual(first["seed"], expected)


class SnapshotStorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "vms"
        self.root.mkdir(mode=0o700)
        self.config = synthetic_config()
        self.key, self.inputs, self.manifest = commit_fixture(self.root, self.config)

    def make_root(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name) / "vms"
        root.mkdir(mode=0o700)
        return root

    def test_constants_match_design(self):
        self.assertEqual(SNAPSHOT_ROOT, Path("/vms"))
        self.assertEqual(SCHEMA, 1)
        self.assertEqual(MANIFEST, "manifest.json")
        self.assertEqual(STAGING_PREFIX, ".build-")
        self.assertEqual(SNAPSHOT_MARGIN_MIB, 8192)
        self.assertIs(TPM_SNAPSHOTS_ENABLED, False)
        self.assertEqual(snapshot_path(self.key, self.root), self.root / self.key)
        with self.assertRaises(SnapshotError):
            snapshot_path("../escape", self.root)
        with self.assertRaises(SnapshotError):
            snapshot_path("A" * 64, self.root)

    def test_commit_verify_and_reject_bad_snapshot_files(self):
        final = self.root / self.key
        self.assertFalse((self.root / f"{STAGING_PREFIX}fixture").exists())
        self.assertEqual(
            self.manifest,
            {
                "schema": SCHEMA,
                "key": self.key,
                "inputs": self.inputs,
                "files": {
                    "disk.qcow2": {
                        "size": len(b"frozen disk bytes"),
                        "sha256": sha256(b"frozen disk bytes").hexdigest(),
                    },
                    "ovmf_vars.fd": {
                        "size": len(b"vars"),
                        "sha256": sha256(b"vars").hexdigest(),
                    },
                    "state.bin": {
                        "size": len(b"frozen memory state"),
                        "sha256": sha256(b"frozen memory state").hexdigest(),
                    },
                    "tpm/tpm2-00.permall": {
                        "size": len(b"tpm state"),
                        "sha256": sha256(b"tpm state").hexdigest(),
                    },
                },
            },
        )
        saved = json.loads((final / MANIFEST).read_text(encoding="utf-8"))
        self.assertEqual(saved, self.manifest)
        self.assertEqual(stat.S_IMODE((final / MANIFEST).stat().st_mode), 0o400)
        for relative in ("disk.qcow2", "state.bin", "ovmf_vars.fd", "tpm/tpm2-00.permall"):
            self.assertEqual(stat.S_IMODE((final / relative).stat().st_mode), 0o400)
        self.assertEqual(stat.S_IMODE(final.stat().st_mode), 0o500)
        self.assertEqual(stat.S_IMODE((final / "tpm").stat().st_mode), 0o500)
        self.assertEqual(verify_snapshot(self.key, self.root), self.manifest)
        self.assertEqual(verify_snapshot(self.key, self.root, verify_hashes=True), self.manifest)

        def copy_root():
            root = self.make_root()
            source = self.root / self.key
            destination = root / self.key
            destination.mkdir(mode=0o700)
            for directory, _, files in os.walk(source):
                relative_dir = Path(directory).relative_to(source)
                target_dir = destination / relative_dir
                target_dir.mkdir(exist_ok=True)
                os.chmod(target_dir, 0o700)
                for filename in files:
                    target = target_dir / filename
                    target.write_bytes((Path(directory) / filename).read_bytes())
                    os.chmod(target, 0o400)
            for directory, _, _ in sorted(os.walk(destination), reverse=True):
                os.chmod(directory, 0o500)
            return root

        cases = []

        def bad_schema(data):
            data["schema"] = SCHEMA + 1

        def wrong_key(data):
            data["key"] = "0" * 64

        def wrong_manifest_file(data):
            data["files"]["disk.qcow2"]["size"] += 1

        cases.extend([
            ("bad schema", bad_schema),
            ("wrong key", wrong_key),
            ("wrong size in manifest", wrong_manifest_file),
        ])
        for name, change in cases:
            with self.subTest(name):
                root = copy_root()
                # rewrite_manifest points at self.root; redo directly on copied root.
                root_snapshot = root / self.key
                path = root_snapshot / MANIFEST
                os.chmod(root_snapshot, 0o700)
                os.chmod(path, 0o600)
                data = json.loads(path.read_text(encoding="utf-8"))
                change(data)
                path.write_text(json.dumps(data), encoding="utf-8")
                os.chmod(path, 0o400)
                os.chmod(root_snapshot, 0o500)
                with self.assertRaises(SnapshotError):
                    verify_snapshot(self.key, root)

        with self.subTest("wrong key path"):
            with self.assertRaises(SnapshotError):
                verify_snapshot("0" * 64, self.root)
        with self.subTest("unsigned key path"):
            with self.assertRaises(SnapshotError):
                verify_snapshot("../escape", self.root)

        # Each mutation gets a fresh copy of the committed tree.
        def mutate_and_verify(mutator, *, verify_hashes=False):
            root = copy_root()
            snapshot_dir = root / self.key
            os.chmod(snapshot_dir, 0o700)
            mutator(snapshot_dir)
            if snapshot_dir.exists():
                os.chmod(snapshot_dir, 0o500)
            with self.assertRaises(SnapshotError):
                verify_snapshot(self.key, root, verify_hashes=verify_hashes)
            return root

        with self.subTest("missing file"):
            mutate_and_verify(lambda snapshot_dir: (snapshot_dir / "disk.qcow2").unlink())
        with self.subTest("symlink file"):
            def make_symlink(snapshot_dir):
                target = snapshot_dir / "disk.qcow2"
                target.unlink()
                target.symlink_to(snapshot_dir / "state.bin")
            mutate_and_verify(make_symlink)
        with self.subTest("non-regular file"):
            def make_directory(snapshot_dir):
                target = snapshot_dir / "disk.qcow2"
                target.unlink()
                target.mkdir(mode=0o500)
            mutate_and_verify(make_directory)
        with self.subTest("writable file"):
            mutate_and_verify(lambda snapshot_dir: os.chmod(snapshot_dir / "disk.qcow2", 0o600))
        with self.subTest("size mismatch"):
            def grow(snapshot_dir):
                target = snapshot_dir / "disk.qcow2"
                os.chmod(target, 0o600)
                with target.open("ab") as stream:
                    stream.write(b"extra")
                os.chmod(target, 0o400)
            mutate_and_verify(grow)
        with self.subTest("hash mismatch only when requested"):
            root = copy_root()
            snapshot_dir = root / self.key
            os.chmod(snapshot_dir, 0o700)
            target = snapshot_dir / "disk.qcow2"
            data = bytearray(target.read_bytes())
            data[0] ^= 0xFF
            os.chmod(target, 0o600)
            target.write_bytes(bytes(data))
            os.chmod(target, 0o400)
            os.chmod(snapshot_dir, 0o500)
            verify_snapshot(self.key, root)
            with self.assertRaises(SnapshotError):
                verify_snapshot(self.key, root, verify_hashes=True)
        with self.subTest("unexpected file"):
            def add_file(snapshot_dir):
                extra = snapshot_dir / "extra.bin"
                extra.write_bytes(b"x")
                os.chmod(extra, 0o400)
            mutate_and_verify(add_file)
        with self.subTest("symlinked snapshot directory"):
            root = copy_root()
            real = root / self.key
            moved = root / "moved"
            os.chmod(real, 0o700)
            real.rename(moved)
            os.chmod(moved, 0o500)
            real.symlink_to(moved, target_is_directory=True)
            with self.assertRaises(SnapshotError):
                verify_snapshot(self.key, root)
        with self.subTest("writable manifest"):
            root = copy_root()
            os.chmod(root / self.key, 0o700)
            os.chmod(root / self.key / MANIFEST, 0o600)
            os.chmod(root / self.key, 0o500)
            with self.assertRaises(SnapshotError):
                verify_snapshot(self.key, root)

    def test_verify_and_commit_bind_key_to_inputs(self):
        root = self.make_root()
        inputs = inputs_for(self.config)
        other_inputs = inputs_for(self.config, seed="f" * 64)
        key = snapshot_key(inputs)
        staging = root / f"{STAGING_PREFIX}mismatch"
        staging.mkdir()
        (staging / "disk.qcow2").write_bytes(b"disk")
        with self.assertRaises(SnapshotError):
            commit_snapshot(staging, root, key, other_inputs)
        self.assertFalse((root / key).exists())
        with self.assertRaises(SnapshotError):
            commit_snapshot(staging, root, key, {"bad": object()})
        self.assertFalse((root / key).exists())

        committed_key, _, _ = commit_fixture(root, self.config)
        snapshot_dir = root / committed_key
        manifest_path = snapshot_dir / MANIFEST
        os.chmod(snapshot_dir, 0o700)
        os.chmod(manifest_path, 0o600)
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["inputs"] = dict(manifest["inputs"], host="tampered-host")
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        os.chmod(manifest_path, 0o400)
        os.chmod(snapshot_dir, 0o500)
        self.assertNotEqual(snapshot_key(manifest["inputs"]), committed_key)
        with self.assertRaises(SnapshotError):
            verify_snapshot(committed_key, root)

    def test_verify_rejects_public_modes_and_wrong_ownership(self):
        root = self.make_root()
        key, _, _ = commit_fixture(root, self.config)

        def copy_root():
            directory = self.make_root()
            source = root / key
            destination = directory / key
            destination.mkdir(mode=0o700)
            for current, _, files in os.walk(source):
                relative_dir = Path(current).relative_to(source)
                target_dir = destination / relative_dir
                target_dir.mkdir(exist_ok=True)
                os.chmod(target_dir, 0o700)
                for filename in files:
                    target = target_dir / filename
                    target.write_bytes((Path(current) / filename).read_bytes())
                    os.chmod(target, 0o400)
            for current, _, _ in sorted(os.walk(destination), reverse=True):
                os.chmod(current, 0o500)
            return directory

        with self.subTest("valid private copy"):
            directory = copy_root()
            self.assertEqual(verify_snapshot(key, directory), json.loads(
                (directory / key / MANIFEST).read_text(encoding="utf-8")
            ))

        cases = [
            ("snapshot dir group readable", lambda current: os.chmod(current / key, 0o550)),
            ("snapshot dir world readable", lambda current: os.chmod(current / key, 0o505)),
            ("snapshot dir owner writable", lambda current: os.chmod(current / key, 0o700)),
            ("nested dir group readable", lambda current: os.chmod(current / key / "tpm", 0o550)),
            ("nested dir world readable", lambda current: os.chmod(current / key / "tpm", 0o505)),
            ("file group readable", lambda current: os.chmod(current / key / "disk.qcow2", 0o440)),
            ("file world readable", lambda current: os.chmod(current / key / "disk.qcow2", 0o404)),
            ("file writable", lambda current: os.chmod(current / key / "disk.qcow2", 0o600)),
            ("manifest group readable", lambda current: os.chmod(current / key / MANIFEST, 0o440)),
            ("manifest world readable", lambda current: os.chmod(current / key / MANIFEST, 0o404)),
            ("manifest writable", lambda current: os.chmod(current / key / MANIFEST, 0o600)),
            ("root group readable", lambda current: os.chmod(current, 0o750)),
            ("root world readable", lambda current: os.chmod(current, 0o705)),
            ("root not owner-only", lambda current: os.chmod(current, 0o710)),
        ]
        for name, mutate in cases:
            with self.subTest(name):
                directory = copy_root()
                mutate(directory)
                with self.assertRaises(SnapshotError):
                    verify_snapshot(key, directory)

        with self.subTest("wrong owner"):
            directory = copy_root()
            with patch("cape_snapshots.os.geteuid", return_value=os.geteuid() + 1):
                with self.assertRaises(SnapshotError):
                    verify_snapshot(key, directory)
                self.assertFalse(usable_snapshot_root(directory))

    def test_snapshot_staging_commit_is_atomic_and_cleanup_removes_orphans(self):
        root = self.make_root()
        key, inputs, _ = commit_fixture(root, self.config)

        orphan_dir = root / f"{STAGING_PREFIX}orphan-dir"
        (orphan_dir / "nested").mkdir(parents=True)
        (orphan_dir / "nested" / "file").write_bytes(b"partial")
        orphan_file = root / f"{STAGING_PREFIX}orphan-file"
        orphan_file.write_bytes(b"partial")
        unrelated = root / "keep.txt"
        unrelated.write_bytes(b"not a snapshot")

        cleanup_staging(root)
        self.assertFalse(orphan_dir.exists())
        self.assertFalse(orphan_file.exists())
        self.assertTrue((root / key).is_dir())
        self.assertTrue(unrelated.is_file())

        # A second commit to an existing key fails and leaves the original intact.
        staging = root / f"{STAGING_PREFIX}second"
        staging.mkdir()
        (staging / "disk.qcow2").write_bytes(b"replacement")
        with self.assertRaises(SnapshotError):
            commit_snapshot(staging, root, key, inputs)
        self.assertTrue(staging.is_dir())
        self.assertEqual((root / key / "disk.qcow2").read_bytes(), b"frozen disk bytes")

        # A rename failure leaves no final directory and preserves staging for cleanup.
        new_inputs = inputs_for(self.config, seed="c" * 64)
        new_key = snapshot_key(new_inputs)
        failing_staging = root / f"{STAGING_PREFIX}rename-failure"
        failing_staging.mkdir()
        (failing_staging / "disk.qcow2").write_bytes(b"new disk")
        with patch("cape_snapshots.os.replace", side_effect=OSError("rename failed")):
            with self.assertRaises(SnapshotError):
                commit_snapshot(failing_staging, root, new_key, new_inputs)
        self.assertFalse((root / new_key).exists())
        self.assertTrue(failing_staging.is_dir())
        cleanup_staging(root)
        self.assertFalse(failing_staging.exists())

        # Symlinks and special files are rejected before commit.
        for name, setup in (
            ("symlink", lambda path: (path / "disk.qcow2").symlink_to(unrelated)),
            ("fifo", lambda path: os.mkfifo(path / "disk.qcow2")),
        ):
            with self.subTest(name):
                bad = root / f"{STAGING_PREFIX}{name}"
                bad.mkdir()
                setup(bad)
                with self.assertRaises(SnapshotError):
                    commit_snapshot(bad, root, "1" * 64, inputs)
                self.assertFalse((root / ("1" * 64)).exists())
                cleanup_staging(root)
                self.assertFalse(bad.exists())

    def test_usable_root_and_budget_fallbacks(self):
        self.assertFalse(usable_snapshot_root(self.root / "missing"))
        self.assertTrue(usable_snapshot_root(self.root))

        locked = self.make_root()
        os.chmod(locked, 0o500)
        self.addCleanup(os.chmod, locked, 0o700)
        self.assertFalse(usable_snapshot_root(locked))

        link = Path(self.temp.name) / "vms-link"
        link.symlink_to(self.root, target_is_directory=True)
        self.assertFalse(usable_snapshot_root(link))

        for mode in (0o750, 0o705, 0o770, 0o777, 0o755):
            with self.subTest(mode=oct(mode)):
                public = self.make_root()
                os.chmod(public, mode)
                self.addCleanup(os.chmod, public, 0o700)
                self.assertFalse(usable_snapshot_root(public))
        with patch("cape_snapshots.os.geteuid", return_value=os.geteuid() + 1):
            self.assertFalse(usable_snapshot_root(self.root))

        # A read-only mount can pass os.access; the write probe must reject it.
        with patch("cape_snapshots.os.open", side_effect=OSError("read-only filesystem")):
            self.assertFalse(usable_snapshot_root(self.root))
        self.assertEqual(list(self.root.glob(".probe-*")), [])
        with patch(
            "cape_snapshots.os.statvfs",
            return_value=SimpleNamespace(f_flag=os.ST_RDONLY),
        ):
            self.assertFalse(usable_snapshot_root(self.root))
        self.assertTrue(usable_snapshot_root(self.root))
        self.assertEqual(list(self.root.glob(".probe-*")), [])

        threshold = (4096 + SNAPSHOT_MARGIN_MIB) * 1024**2
        with patch(
            "cape_snapshots.shutil.disk_usage",
            return_value=SimpleNamespace(total=threshold, used=0, free=threshold),
        ):
            self.assertTrue(check_snapshot_space(self.root, 4096))
        with patch(
            "cape_snapshots.shutil.disk_usage",
            return_value=SimpleNamespace(total=threshold, used=0, free=threshold - 1),
        ):
            self.assertFalse(check_snapshot_space(self.root, 4096))
        self.assertFalse(check_snapshot_space(self.root / "missing", 4096))

        tpm_image = self.config["cape"]["managed"]["windows"]["images"]["client"]
        plain_image = self.config["cape"]["managed"]["windows"]["images"]["server"]
        self.assertFalse(cape_snapshots.snapshot_supported(tpm_image))
        self.assertTrue(cape_snapshots.snapshot_supported(plain_image))
        with patch.object(cape_snapshots, "TPM_SNAPSHOTS_ENABLED", True):
            self.assertTrue(cape_snapshots.snapshot_supported(tpm_image))
            self.assertTrue(cape_snapshots.snapshot_supported(plain_image))

    def test_snapshot_cli_lists_verifies_prunes_and_removes(self):
        root = self.make_root()

        def build(**overrides):
            inputs = inputs_for(self.config, **overrides)
            key = snapshot_key(inputs)
            staging = root / f"{STAGING_PREFIX}{key[:8]}"
            staging.mkdir()
            (staging / "disk.qcow2").write_bytes(b"disk")
            commit_snapshot(staging, root, key, inputs)
            return key

        current = build()
        stale_revision = build(revision="old-revision")
        stale_host = build(host="old-host")
        stale_tools = build(tools={"qemu": "QEMU old", "swtpm": "TPM old"})
        stale_ovmf = build(ovmf=OVMF | {"vars": "0" * 64})
        stray_staging = root / f"{STAGING_PREFIX}leftover"
        stray_staging.mkdir()

        stdout, stderr = StringIO(), StringIO()
        with (
            patch.object(cape_snapshots, "SNAPSHOT_ROOT", root),
            patch.object(cape_snapshots, "REVISION", "rev1"),
            patch.object(cape_snapshots, "host_fingerprint", return_value=HOST),
            patch.object(cape_snapshots, "tool_versions", return_value=dict(TOOLS)),
            patch.object(cape_snapshots, "ovmf_digests", return_value=dict(OVMF)),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            self.assertEqual(cape_snapshots.main(["list"]), 0)
            listed = stdout.getvalue().splitlines()
            self.assertEqual(
                listed,
                sorted([current, stale_revision, stale_host, stale_tools, stale_ovmf]),
            )
            self.assertNotIn(str(stray_staging.name), listed)

            stdout, stderr = StringIO(), StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(cape_snapshots.main(["verify"]), 0)
                self.assertEqual(cape_snapshots.main(["verify", "--hashes"]), 0)
            for key in (current, stale_revision):
                self.assertIn(key, stdout.getvalue())

            # Corrupt one snapshot to prove verify reports failure.
            corrupt = root / stale_ovmf
            os.chmod(corrupt, 0o700)
            os.chmod(corrupt / "disk.qcow2", 0o600)
            (corrupt / "disk.qcow2").write_bytes(b"corrupt")
            os.chmod(corrupt / "disk.qcow2", 0o400)
            os.chmod(corrupt, 0o500)
            stdout, stderr = StringIO(), StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(cape_snapshots.main(["verify", "--hashes"]), 1)
            self.assertIn(stale_ovmf, stderr.getvalue())

            # A snapshot whose manifest inputs no longer match its key is pruned.
            tampered = build(seed="f" * 64)
            tampered_dir = root / tampered
            os.chmod(tampered_dir, 0o700)
            os.chmod(tampered_dir / MANIFEST, 0o600)
            tampered_manifest = json.loads((tampered_dir / MANIFEST).read_text(encoding="utf-8"))
            tampered_manifest["inputs"]["host"] = "tampered-host"
            (tampered_dir / MANIFEST).write_text(
                json.dumps(tampered_manifest), encoding="utf-8"
            )
            os.chmod(tampered_dir / MANIFEST, 0o400)
            os.chmod(tampered_dir, 0o500)

            stdout, stderr = StringIO(), StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(cape_snapshots.main(["prune"]), 0)
            self.assertTrue((root / current).is_dir())
            for stale in (stale_revision, stale_host, stale_tools, stale_ovmf, tampered):
                self.assertFalse((root / stale).exists())
            # Prune is limited to snapshots and leaves staging to cleanup_staging.
            self.assertTrue(stray_staging.is_dir())

            stdout, stderr = StringIO(), StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(cape_snapshots.main(["remove", current]), 0)
                self.assertEqual(cape_snapshots.main(["remove", current]), 0)
                self.assertEqual(cape_snapshots.main(["remove", "not-a-key"]), 1)
            self.assertFalse((root / current).exists())

    def test_invalidate_snapshot_is_idempotent_and_keeps_root(self):
        invalidate_snapshot(self.key, self.root)
        self.assertFalse((self.root / self.key).exists())
        self.assertTrue(self.root.is_dir())
        invalidate_snapshot(self.key, self.root)
        with self.assertRaises(SnapshotError):
            invalidate_snapshot("../escape", self.root)


if __name__ == "__main__":
    unittest.main()
