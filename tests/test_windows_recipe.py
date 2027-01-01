"""Static checks for the Windows guest image recipe and bootstrap assets."""

from pathlib import Path
import json
import re
import shutil
import subprocess
import unittest


ROOT = Path(__file__).parent.parent
RECIPE = ROOT / "guest" / "windows" / "README.md"
AGENT = ROOT / "guest" / "windows" / "c4-agent.ps1"
BUILD = ROOT / "guest" / "windows" / "build"
CAPE_REVISION = "dadfb44166a7e0b5019dc5df0172a3a517996907"
BUILD_FILES = (
    "autounattend_server.xml",
    "autounattend_win11.xml",
    "C4PREP/setup.ps1",
    "C4PREP/setup2.ps1",
    "C4PREP/setup3.ps1",
    "C4PREP/fixdrivers.ps1",
    "C4PREP/fixvirtio.ps1",
    "C4PREP/requirements.txt",
    "C4PREP/c4-agent.ps1",
    "C4PREP/C4Finish.cmd",
    "C4PREP/C4Fix.cmd",
    "C4PREP/resume.cmd",
    "C4PREP/runonce.reg",
    "scripts/mkseed.sh",
    "scripts/set_runonce.sh",
    "scripts/edit_hive.sh",
    "scripts/run_server_build.sh",
    "scripts/run_win11_build.sh",
    "scripts/run_server_fix.sh",
    "scripts/run_win11_fix.sh",
    "scripts/run_server.sh",
    "scripts/run_win11.sh",
    "scripts/run_server_resume.sh",
    "scripts/run_resume_win11.sh",
    "scripts/run_server_test.sh",
    "scripts/run_win11_test.sh",
)


class WindowsRecipeTests(unittest.TestCase):
    def test_recipe_and_bootstrap_files_exist(self):
        self.assertTrue(AGENT.is_file(), f"Missing {AGENT}")
        self.assertTrue(RECIPE.is_file(), f"Missing {RECIPE}")

    def test_build_assets_are_present_without_binaries_or_secrets(self):
        for relative in BUILD_FILES:
            with self.subTest(file=relative):
                self.assertTrue(
                    (BUILD / relative).is_file(), f"Missing {BUILD / relative}"
                )
        self.assertTrue((BUILD / "README.md").is_file(), f"Missing {BUILD / 'README.md'}")
        self.assertTrue((BUILD / "inputs.json").is_file(), f"Missing {BUILD / 'inputs.json'}")
        self.assertEqual(
            (BUILD / "C4PREP" / "c4-agent.ps1").read_text(encoding="utf-8"),
            AGENT.read_text(encoding="utf-8"),
        )
        forbidden_suffixes = {
            ".exe",
            ".whl",
            ".iso",
            ".qcow2",
            ".pem",
            ".png",
            ".ppm",
            ".jpg",
            ".jpeg",
        }
        for path in BUILD.rglob("*"):
            if not path.is_file():
                continue
            lowered = path.name.lower()
            with self.subTest(file=str(path.relative_to(BUILD))):
                self.assertNotIn(path.suffix.lower(), forbidden_suffixes)
                self.assertNotIn("awscreds", lowered)
                self.assertNotEqual(lowered, "cape.tar.gz")
        self.assertIn(
            "C4Sandbox2026",
            (BUILD / "C4PREP" / "setup.ps1").read_text(encoding="utf-8"),
        )
        inputs = json.loads((BUILD / "inputs.json").read_text(encoding="utf-8"))
        self.assertEqual(inputs["cape_revision"], CAPE_REVISION)
        self.assertEqual(
            {image["kind"] for image in inputs["images"].values()},
            {"server", "client"},
        )

    def test_cape_managed_image_has_virtualization_and_seed_packages(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        match = re.search(
            r"^FROM\s+\S+\s+AS\s+cape-managed\s*$(.*?)(?=^FROM\s)",
            dockerfile,
            re.MULTILINE | re.DOTALL,
        )
        self.assertIsNotNone(match, "cape-managed stage not found")
        stage = match.group(1)
        for package in ("ovmf", "swtpm", "qemu-utils", "genisoimage"):
            with self.subTest(package=package):
                self.assertRegex(stage, rf"(?m)(?:^|\s){re.escape(package)}(?:\s|\\|$)")

    def test_recipe_documents_offline_images_and_public_licensing(self):
        recipe = RECIPE.read_text(encoding="utf-8")
        lowered = recipe.lower()
        for phrase in (
            "Windows Server 2025",
            "Desktop Experience",
            "Windows 11",
            "Pro",
            "Enterprise",
            "Edu",
            "UEFI",
            "Secure Boot",
            "TPM 2.0",
            "52:54:00:12:34:56",
            "52:54:00:12:34:57",
            "C4Agent",
            "c4-agent.ps1",
            "auto-logon",
            "unactivated",
            "c4.json",
            "C4SEED",
            "C:\\cape",
            "virtio",
            "qemu-img convert",
            "sha256sum",
            "/var/lib/c4-sandbox/windows/",
            "0444",
            "root",
            CAPE_REVISION,
        ):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, recipe)
        for phrase in ("no product key", "no baked", "no addresses", "no keys", "sample"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, lowered)
        self.assertNotRegex(recipe, r"\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b")
        self.assertIn("staging", lowered)

    def test_bootstrap_has_no_shell_interpolation_or_baked_secrets(self):
        agent = AGENT.read_text(encoding="utf-8")
        self.assertIn("$ErrorActionPreference = 'Stop'", agent)
        self.assertNotRegex(agent, r"(?i)\bInvoke-Expression\b")
        self.assertNotRegex(agent, r"(?i)(?<![\w-])iex\b")
        self.assertNotRegex(agent, r"\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}\b")
        for token in (
            "slmgr.vbs",
            "/ipk",
            "/skms",
            "/ato",
            "52:54:00:12:34:56",
            "52:54:00:12:34:57",
            "C4SEED",
            "c4.json",
            "InvocationName",
            "C4 license step failed",
        ):
            with self.subTest(token=token):
                self.assertIn(token, agent)
        self.assertNotRegex(agent.split("if ($MyInvocation.InvocationName")[0], r"(?i)\bStart-Process\b.*-[A-Za-z]*\s+['\"]")

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell is required to exercise c4-agent.ps1")
    def test_powershell_bootstrap_functions(self):
        test = ROOT / "tests" / "c4-agent.ps1"
        result = subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(test)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("c4-agent tests passed", result.stdout)


if __name__ == "__main__":
    unittest.main()
