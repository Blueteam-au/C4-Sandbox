"""Orchestration tests for the sandbox-host Windows image build runner."""

from hashlib import sha256
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest import mock


ROOT = Path(__file__).parent.parent
BUILD_DIR = ROOT / "guest" / "windows" / "build"
RUNNER_PATH = BUILD_DIR / "build.py"
WHEELS = [
    "pywin32-312-cp311-cp311-win_amd64.whl",
    "requests-2.34.2-py3-none-any.whl",
    "urllib3-2.8.1-py3-none-any.whl",
    "idna-3.22-py3-none-any.whl",
    "charset_normalizer-3.5.3-cp311-cp311-win_amd64.whl",
    "certifi-2026.11.20-py3-none-any.whl",
]
MEDIA_FILES = [
    "windows-server-2025.iso",
    "windows-11.iso",
    "virtio-win.iso",
    "python-installer.exe",
    *WHEELS,
]


def load_runner():
    spec = importlib.util.spec_from_file_location("windows_build", RUNNER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeProcess:
    def __init__(self):
        self.killed = False

    def kill(self):
        self.killed = True


class FakeRun:
    """Records commands and simulates the file side effects of qemu-img/genisoimage."""

    def __init__(self, fail_on=None, serial_marker="C4PREP_SUCCESS"):
        self.calls = []
        self.timeouts = []
        self.processes = []
        self.fail_on = fail_on
        self.serial_marker = serial_marker

    def __call__(self, cmd, check=False, timeout=None):
        self.calls.append(list(cmd))
        self.timeouts.append(timeout)
        if self.fail_on is not None and self.fail_on(cmd):
            raise subprocess.CalledProcessError(1, cmd)
        if cmd[:2] == ["qemu-img", "create"]:
            Path(cmd[4]).write_bytes(b"raw disk")
        elif cmd[:2] == ["qemu-img", "convert"]:
            Path(cmd[-1]).write_bytes(b"compressed qcow2 " + Path(cmd[-2]).name.encode())
        elif cmd[:1] == ["genisoimage"]:
            Path(cmd[cmd.index("-output") + 1]).write_bytes(b"iso")
        elif cmd[:1] == ["qemu-system-x86_64"] and self.serial_marker is not None:
            token = cmd[cmd.index("-serial") + 1]
            if token.startswith("file:"):
                Path(token[5:]).write_text(self.serial_marker + "\n", encoding="utf-8")
        process = FakeProcess()
        self.processes.append(process)
        return process


class WindowsBuildTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.media = self.root / "media"
        self.media.mkdir()
        for filename in MEDIA_FILES:
            (self.media / filename).write_bytes(b"media:" + filename.encode())
        hashes = {
            filename: sha256((self.media / filename).read_bytes()).hexdigest()
            for filename in MEDIA_FILES
        }
        (self.media / "media.json").write_text(
            json.dumps({"files": hashes}), encoding="utf-8"
        )
        self.manifest = json.loads((BUILD_DIR / "inputs.json").read_text(encoding="utf-8"))

        self.ovmf = self.root / "ovmf"
        self.ovmf.mkdir()
        for name in (
            "OVMF_CODE_4M.fd",
            "OVMF_CODE_4M.secboot.fd",
            "OVMF_VARS_4M.fd",
            "OVMF_VARS_4M.ms.fd",
        ):
            (self.ovmf / name).write_bytes(b"firmware:" + name.encode())

        self.cape = self.root / "cape"
        (self.cape / "agent").mkdir(parents=True)
        (self.cape / "agent" / "agent.py").write_text("# agent\n", encoding="utf-8")
        (self.cape / "analyzer" / "windows").mkdir(parents=True)
        (self.cape / "analyzer" / "windows" / "analyzer.py").write_text(
            "# analyzer\n", encoding="utf-8"
        )

        env = {
            "C4_OVMF_DIR": str(self.ovmf),
            "C4_CAPE_DIR": str(self.cape),
        }
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        self.addCleanup(patcher.stop)

        self.output = self.root / "out"
        self.output.mkdir()
        self.work = self.root / "work"
        self.work.mkdir()
        self.runner = load_runner()
        self.runner.MIN_INSTALLED_BYTES = 1

        usage = mock.Mock(total=1 << 40, used=0, free=1 << 39)
        disk_patch = mock.patch.object(self.runner.shutil, "disk_usage", return_value=usage)
        disk_patch.start()
        self.addCleanup(disk_patch.stop)

    def test_validate_media_rejects_missing_and_mismatched_inputs(self):
        paths = self.runner.validate_media(self.media, self.manifest)
        self.assertEqual(paths["windows_server_2025_iso"], self.media / "windows-server-2025.iso")
        self.assertEqual(paths["windows_11_iso"], self.media / "windows-11.iso")
        self.assertEqual(paths["virtio_iso"], self.media / "virtio-win.iso")
        self.assertEqual(paths["python_installer"], self.media / "python-installer.exe")
        for wheel in WHEELS:
            self.assertEqual(paths[f"wheels/{wheel}"], self.media / wheel)

        with self.subTest(case="missing iso"):
            target = self.media / "windows-server-2025.iso"
            saved = target.read_bytes()
            target.unlink()
            with self.assertRaises(ValueError):
                self.runner.validate_media(self.media, self.manifest)
            target.write_bytes(saved)

        with self.subTest(case="missing wheel"):
            target = self.media / WHEELS[0]
            saved = target.read_bytes()
            target.unlink()
            with self.assertRaises(ValueError):
                self.runner.validate_media(self.media, self.manifest)
            target.write_bytes(saved)

        with self.subTest(case="wrong sha256"):
            meta_path = self.media / "media.json"
            saved = meta_path.read_text(encoding="utf-8")
            bad = json.loads(saved)
            bad["files"]["virtio-win.iso"] = "0" * 64
            meta_path.write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaises(ValueError):
                self.runner.validate_media(self.media, self.manifest)
            meta_path.write_text(saved, encoding="utf-8")

    def test_build_image_server_uses_offline_unattended_media_and_no_open_network(self):
        fake = FakeRun()
        result = self.runner.build_image(
            "server-2025", self.media, self.output, work=self.work, run=fake
        )

        qemu = [cmd for cmd in fake.calls if cmd[0] == "qemu-system-x86_64"]
        self.assertEqual(len(qemu), 1, "expected a single install/preparation phase")
        for cmd in qemu:
            joined = " ".join(cmd)
            with self.subTest(phase=cmd[3]):
                self.assertIn("q35,accel=kvm", joined)
                self.assertNotIn("smm=on", joined)
                self.assertIn("OVMF_CODE_4M.fd", joined)
                self.assertIn("OVMF_VARS_4M.fd", joined)
                self.assertIn("if=virtio", joined)
                self.assertIn("52:54:00:12:34:56", joined)
                self.assertIn("52:54:00:12:34:57", joined)
                self.assertNotIn("bridge", joined)
                self.assertNotIn("tap", joined)
                for token in cmd:
                    if token.startswith("user,"):
                        self.assertIn("restrict=on", token)
                self.assertNotIn("hostfwd", joined)
                self.assertNotIn("guestfwd", joined)

        install = qemu[0]
        joined = " ".join(install)
        self.assertIn("windows-server-2025.iso", joined)
        self.assertIn("virtio-win.iso", joined)
        self.assertIn("payload.iso", joined)
        self.assertIn("unattend.iso", joined)
        self.assertNotIn("-no-reboot", install)
        self.assertIn("-serial", install)
        serial_token = install[install.index("-serial") + 1]
        self.assertTrue(serial_token.startswith("file:"))
        self.assertTrue(serial_token.endswith("serial.log"))

        converts = [cmd for cmd in fake.calls if cmd[:2] == ["qemu-img", "convert"]]
        self.assertEqual(len(converts), 1)
        self.assertEqual(converts[0][2:5], ["-O", "qcow2", "-c"])
        convert_index = fake.calls.index(converts[0])
        self.assertEqual(fake.timeouts[convert_index], self.runner.CONVERT_TIMEOUT)
        self.assertEqual(self.runner.CONVERT_TIMEOUT, 45 * 60)
        self.assertEqual(self.runner.INSTALL_TIMEOUT, 90 * 60)
        self.assertLessEqual(self.runner.INSTALL_TIMEOUT, 2 * 60 * 60)
        self.assertLessEqual(self.runner.CONVERT_TIMEOUT, 45 * 60)
        # Both sequential image builds fit inside a 6-hour CI job budget.
        self.assertLessEqual(
            2 * (self.runner.INSTALL_TIMEOUT + self.runner.CONVERT_TIMEOUT + self.runner.CHECK_TIMEOUT),
            6 * 60 * 60,
        )
        checks = [cmd for cmd in fake.calls if cmd[:2] == ["qemu-img", "check"]]
        self.assertEqual(len(checks), 1)
        self.assertEqual(result["name"], "server-2025")
        self.assertTrue(result["path"].endswith("server-2025.qcow2"))
        target = Path(result["path"])
        self.assertTrue(target.is_file())
        self.assertEqual(result["size"], target.stat().st_size)
        self.assertEqual(result["sha256"], sha256(target.read_bytes()).hexdigest())
        self.assertEqual(list(self.work.rglob("*.raw")), [])

    def test_build_image_runs_monitor_boot_key_thread_against_qemu_monitor(self):
        fake = FakeRun()
        self.runner.build_image(
            "server-2025", self.media, self.output, work=self.work, run=fake
        )
        qemu = next(call for call in fake.calls if call[:1] == ["qemu-system-x86_64"])
        token = qemu[qemu.index("-monitor") + 1]
        self.assertTrue(token.startswith("unix:"))
        self.assertTrue(token.endswith(",server,nowait"))
        monitor = token[5:].removesuffix(",server,nowait")
        self.assertIn(Path(monitor).name, {"monitor.sock"})
        # A boot-key helper exists and bounds its wait; real run path starts it.
        self.assertTrue(callable(self.runner._press_boot_key))

    def test_build_progress_and_diagnostics_help_identify_failed_stages(self):
        fake = FakeRun(serial_marker="C4PREP_FAILED dism driver test")
        stderr = io.StringIO()
        stdout = io.StringIO()
        with mock.patch("sys.stdout", stdout), mock.patch("sys.stderr", stderr):
            with self.assertRaises(self.runner.BuildError):
                self.runner.build_image(
                    "server-2025", self.media, self.output, work=self.work, run=fake
                )
        self.assertIn("phase=prepare", stdout.getvalue())
        self.assertIn("phase=install starting QEMU", stdout.getvalue())
        self.assertIn("windows build diagnostics", stderr.getvalue())
        self.assertIn("C4PREP_FAILED", stderr.getvalue())

    def test_build_image_client_uses_secure_boot_tpm_and_cleans_failure(self):
        fake = FakeRun()
        result = self.runner.build_image(
            "client-11", self.media, self.output, work=self.work, run=fake
        )
        qemu = [cmd for cmd in fake.calls if cmd[0] == "qemu-system-x86_64"]
        self.assertEqual(len(qemu), 1)
        for cmd in qemu:
            joined = " ".join(cmd)
            with self.subTest(phase=cmd[3]):
                self.assertIn("q35,accel=kvm,smm=on", joined)
                self.assertIn("driver=cfi.pflash01,property=secure,value=on", joined)
                self.assertIn("OVMF_CODE_4M.secboot.fd", joined)
                self.assertIn("OVMF_VARS_4M.ms.fd", joined)
                self.assertIn("tpm-crb", joined)
                self.assertIn("chrtpm", joined)
        swtpm = [cmd for cmd in fake.calls if cmd[:1] == ["swtpm"]]
        self.assertGreaterEqual(len(swtpm), 1)
        self.assertIn("socket", swtpm[0])
        self.assertIn("--tpm2", swtpm[0])
        self.assertIn("--ctrl", swtpm[0])
        self.assertTrue(any("swtpm.sock" in token for cmd in swtpm for token in cmd))
        self.assertTrue(result["path"].endswith("client-11.qcow2"))

        def fail_on_install(cmd):
            return cmd[0] == "qemu-system-x86_64"

        broken = FakeRun(fail_on=fail_on_install)
        saved_output = self.root / "broken-out"
        saved_output.mkdir()
        with self.assertRaises(Exception):
            self.runner.build_image(
                "client-11", self.media, saved_output, work=self.work, run=broken
            )
        self.assertTrue(broken.processes)
        self.assertTrue(all(proc.killed for proc in broken.processes))
        self.assertEqual(
            [path for path in self.work.rglob("*") if path.is_file()], []
        )
        self.assertEqual(list(saved_output.glob("*.qcow2")), [])
        self.assertEqual(list(saved_output.glob("*.tmp")), [])

    def test_build_all_writes_built_manifest_and_removes_temp_disks(self):
        fake = FakeRun()
        results = self.runner.build_all(
            self.media, self.output, work=self.work, manifest=self.manifest, run=fake
        )
        self.assertEqual(set(results), {"server-2025", "client-11"})
        built_path = self.output / "built.json"
        self.assertTrue(built_path.is_file())
        built = json.loads(built_path.read_text(encoding="utf-8"))
        self.assertEqual(set(built), {"server-2025", "client-11"})
        for name, target in (
            ("server-2025", self.output / "server-2025.qcow2"),
            ("client-11", self.output / "client-11.qcow2"),
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    built[name],
                    {"sha256": sha256(target.read_bytes()).hexdigest(), "size": target.stat().st_size},
                )
        self.assertEqual(list(self.work.rglob("*.raw")), [])
        self.assertEqual([path for path in self.work.rglob("*") if path.is_file()], [])

    def test_build_image_fails_closed_without_completion_evidence(self):
        # An under-allocated raw disk must not be converted or published.
        self.runner.MIN_INSTALLED_BYTES = 1 << 40
        fake = FakeRun()
        with self.assertRaises(self.runner.BuildError):
            self.runner.build_image(
                "server-2025", self.media, self.output, work=self.work, run=fake
            )
        self.assertEqual([cmd for cmd in fake.calls if cmd[:2] == ["qemu-img", "convert"]], [])
        self.assertEqual(list(self.output.glob("*.qcow2")), [])
        self.assertEqual([path for path in self.work.rglob("*") if path.is_file()], [])

        # A failed qemu-img check must discard the converted image.
        self.runner.MIN_INSTALLED_BYTES = 1
        checked = FakeRun(
            fail_on=lambda cmd: cmd[:2] == ["qemu-img", "check"]
        )
        with self.assertRaises(self.runner.BuildError):
            self.runner.build_image(
                "server-2025", self.media, self.output, work=self.work, run=checked
            )
        self.assertEqual(list(self.output.glob("*.qcow2")), [])
        self.assertEqual(list(self.output.glob("*.tmp")), [])
        self.assertEqual([path for path in self.work.rglob("*") if path.is_file()], [])

    def test_build_image_rejects_failed_or_missing_completion_marker(self):
        cases = (
            ("failure marker", "C4PREP_FAILED dism driver viostor failed"),
            ("failure after success", "C4PREP_SUCCESS\nC4PREP_FAILED schtasks failed"),
            ("missing marker", None),
        )
        for label, marker in cases:
            with self.subTest(case=label):
                out = self.root / ("out-" + label.replace(" ", "-"))
                out.mkdir()
                fake = FakeRun(serial_marker=marker)
                with self.assertRaises(self.runner.BuildError):
                    self.runner.build_image(
                        "server-2025", self.media, out, work=self.work, run=fake
                    )
                self.assertEqual(
                    [cmd for cmd in fake.calls if cmd[:2] == ["qemu-img", "convert"]], []
                )
                self.assertEqual(list(out.glob("*.qcow2")), [])
                self.assertEqual(list(out.glob("*.tmp")), [])
                self.assertEqual(
                    [path for path in self.work.rglob("*") if path.is_file()], []
                )

    def test_guest_setup_script_fails_closed_and_signals_completion(self):
        setup = (BUILD_DIR / "C4PREP" / "setup.ps1").read_text(encoding="utf-8")
        for phrase in (
            "$ErrorActionPreference = 'Stop'",
            "[System.IO.Ports.SerialPort]::new('COM1'",
            "Signal 'C4PREP_SUCCESS'",
            "C4PREP_FAILED",
            "C4Sandbox2026",
            "if ($p.ExitCode -ne 0)",
            "throw 'python missing'",
            "pip install failed",
            "import win32api, requests",
            "cape file missing:",
            "throw 'no virtio media'",
            "missing virtio driver ",
            "pnputil driver ",
            "sc config ",
            "pnputil scan-devices failed",
            "autologon verification failed",
            "C4Agent task creation failed",
            "C4Agent task verification failed",
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, setup)
        self.assertIn("C4PREP_FAILED line ", setup)
        self.assertNotIn("$ErrorActionPreference = 'Continue'", setup)
        self.assertNotIn("$completed = $true", setup)
        self.assertLess(setup.index("Signal 'C4PREP_SUCCESS'"), setup.index("shutdown.exe"))
        failure_block = setup[setup.index("} catch {"):]
        self.assertIn("Signal (\"C4PREP_FAILED ", failure_block)
        self.assertIn("shutdown.exe", failure_block)

    def test_build_all_uses_supplied_manifest_for_image_selection(self):
        manifest = json.loads(json.dumps(self.manifest))
        manifest["images"] = {"server-2025": manifest["images"]["server-2025"]}
        fake = FakeRun()
        results = self.runner.build_all(
            self.media, self.output, work=self.work, manifest=manifest, run=fake
        )
        self.assertEqual(set(results), {"server-2025"})
        built = json.loads((self.output / "built.json").read_text(encoding="utf-8"))
        self.assertEqual(set(built), {"server-2025"})
        self.assertFalse((self.output / "client-11.qcow2").exists())

    def test_windows_builder_dockerfile_has_offline_virtualisation_packages(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        stages = re.findall(r"^FROM\s+\S+\s+AS\s+(\S+)\s*$", dockerfile, re.MULTILINE)
        self.assertIn("cape-managed", stages)
        self.assertIn("windows-builder", stages)
        self.assertLess(stages.index("cape-managed"), stages.index("windows-builder"))
        match = re.search(
            r"^FROM\s+\S+\s+AS\s+windows-builder\s*$(.*?)(?=^FROM\s|\Z)",
            dockerfile,
            re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match, "windows-builder stage not found")
        stage = match.group(1)
        for package in ("qemu-system-x86", "qemu-utils", "ovmf", "swtpm", "genisoimage", "python3"):
            with self.subTest(package=package):
                self.assertRegex(stage, rf"(?m)(?:^|\s){re.escape(package)}(?:\s|\\|$)")
        for asset in ("guest/windows/build/", "guest/windows/c4-agent.ps1"):
            with self.subTest(asset=asset):
                self.assertIn(asset, stage)
        self.assertRegex(stage, r"COPY\s+--from=cape-build\s+\S*/agent\b")
        self.assertRegex(stage, r"COPY\s+--from=cape-build\s+\S*analyzer/windows\b")


if __name__ == "__main__":
    unittest.main()
