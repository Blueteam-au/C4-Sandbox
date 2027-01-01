from hashlib import sha256
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import windows_images
from windows_images import MANIFEST, apply_hashes, verify_images, write_manifest


def windows_config(files):
    images = {}
    for name, (filename, data) in files.items():
        images[name] = {
            "path": "/app/windows/" + filename,
            "sha256": sha256(data).hexdigest(),
            "kind": "server",
            "firmware": "uefi",
            "secure_boot": False,
            "tpm": False,
            "disk_gib": 64,
        }
    return {"cape": {"managed": {"windows": {"images": images}}}}


class WindowsImageTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "windows"
        self.root.mkdir()
        self.files = {
            "server-2025": ("server-2025.qcow2", b"server image bytes"),
            "client-11": ("client-11.qcow2", b"client image bytes!"),
        }
        for filename, data in self.files.values():
            (self.root / filename).write_bytes(data)
            os.chmod(self.root / filename, 0o444)
        os.chmod(self.root, 0o711)
        self.config = windows_config(self.files)

    def test_write_manifest_verifies_images_and_worker_checks_manifest(self):
        manifest = write_manifest(self.config, self.root, "rev1")
        path = self.root / MANIFEST
        self.assertTrue(path.is_file())
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)
        saved = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(saved["catalog_revision"], "rev1")
        for name, (filename, data) in self.files.items():
            expected = {"sha256": sha256(data).hexdigest(), "size": len(data)}
            self.assertEqual(saved["images"][name], expected)
            self.assertEqual(manifest["images"][name], expected)
        verify_images(self.config, self.root, "rev1")

    def test_verify_images_rejects_mismatched_or_unsafe_state(self):
        def bad_sha(config, root):
            config["cape"]["managed"]["windows"]["images"]["server-2025"]["sha256"] = "0" * 64

        def remove_file(config, root):
            (root / "client-11.qcow2").unlink()

        def symlink_file(config, root):
            target = root / "server-2025.qcow2"
            target.unlink()
            target.symlink_to(root / "client-11.qcow2")

        def writable_file(config, root):
            os.chmod(root / "server-2025.qcow2", 0o644)

        cases = [
            ("bad sha", bad_sha, "rev1"),
            ("bad revision", lambda config, root: None, "rev2"),
            ("missing file", remove_file, "rev1"),
            ("symlink file", symlink_file, "rev1"),
            ("writable file", writable_file, "rev1"),
        ]
        for name, change, revision in cases:
            with self.subTest(name), TemporaryDirectory() as directory:
                root = Path(directory) / "windows"
                root.mkdir()
                for filename, data in self.files.values():
                    (root / filename).write_bytes(data)
                    os.chmod(root / filename, 0o444)
                os.chmod(root, 0o711)
                write_manifest(self.config, root, "rev1")
                config = json.loads(json.dumps(self.config))
                change(config, root)
                with self.assertRaises(ValueError):
                    verify_images(config, root, revision)

    def test_write_manifest_rejects_symlink_and_writable_or_duplicate_manifest(self):
        os.chmod(self.root / "server-2025.qcow2", 0o644)
        with self.assertRaises(ValueError):
            write_manifest(self.config, self.root, "rev1")
        os.chmod(self.root / "server-2025.qcow2", 0o444)

        target = self.root / "server-2025.qcow2"
        copy = self.root / "real.qcow2"
        target.rename(copy)
        target.symlink_to(copy)
        with self.assertRaises(ValueError):
            write_manifest(self.config, self.root, "rev1")

    def test_manifest_rejects_duplicate_keys_and_extra_images(self):
        write_manifest(self.config, self.root, "rev1")
        path = self.root / MANIFEST
        saved = json.loads(path.read_text(encoding="utf-8"))
        duplicate = ('{"catalog_revision":"rev1","catalog_revision":"rev1","images":'
                     + json.dumps(saved["images"]) + "}")
        os.chmod(path, 0o644)
        path.write_text(duplicate, encoding="utf-8")
        os.chmod(path, 0o444)
        with self.assertRaises(ValueError):
            verify_images(self.config, self.root, "rev1")
        extra = json.loads(json.dumps(saved))
        extra["images"]["extra"] = {"sha256": "0" * 64, "size": 1}
        os.chmod(path, 0o644)
        path.write_text(json.dumps(extra), encoding="utf-8")
        os.chmod(path, 0o444)
        with self.assertRaises(ValueError):
            verify_images(self.config, self.root, "rev1")

    def test_rejects_writable_or_symlinked_windows_directory(self):
        write_manifest(self.config, self.root, "rev1")
        for mode in (0o775, 0o717, 0o733):
            with self.subTest(mode=oct(mode)):
                os.chmod(self.root, mode)
                try:
                    with self.assertRaises(ValueError):
                        write_manifest(self.config, self.root, "rev1")
                    with self.assertRaises(ValueError):
                        verify_images(self.config, self.root, "rev1")
                finally:
                    os.chmod(self.root, 0o711)
        link = Path(self.temp.name) / "windows-link"
        link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            write_manifest(self.config, link, "rev1")
        with self.assertRaises(ValueError):
            verify_images(self.config, link, "rev1")

    def test_rejects_image_paths_outside_the_windows_directory(self):
        for bad in ("/tmp/server-2025.qcow2", "/app/windows/../server-2025.qcow2",
                    "/app/windows/sub/server-2025.qcow2", "/app/windows/Bad Name.qcow2"):
            config = json.loads(json.dumps(self.config))
            config["cape"]["managed"]["windows"]["images"]["server-2025"]["path"] = bad
            with self.subTest(bad), self.assertRaises(ValueError):
                write_manifest(config, self.root, "rev1")

    def test_apply_hashes_replaces_runtime_catalog_hashes_and_rejects_mismatch(self):
        original = json.loads(json.dumps(self.config))
        new_hashes = {
            "server-2025": sha256(b"rebuilt server").hexdigest(),
            "client-11": sha256(b"rebuilt client").hexdigest(),
        }
        built = {
            name: {"sha256": digest, "size": 12345}
            for name, digest in new_hashes.items()
        }
        updated = apply_hashes(self.config, built)
        self.assertIsNot(updated, self.config)
        self.assertEqual(self.config, original)
        images = updated["cape"]["managed"]["windows"]["images"]
        for name, digest in new_hashes.items():
            self.assertEqual(images[name]["sha256"], digest)
            # Other image fields are preserved from the catalog.
            self.assertEqual(
                {key: value for key, value in images[name].items() if key != "sha256"},
                {key: value for key, value in original["cape"]["managed"]["windows"]["images"][name].items()
                 if key != "sha256"},
            )
            self.assertEqual(self.config["cape"]["managed"]["windows"]["images"][name]["sha256"],
                             original["cape"]["managed"]["windows"]["images"][name]["sha256"])

        bad_cases = [
            ("missing image", {"server-2025": {"sha256": new_hashes["server-2025"]}}),
            ("extra image", built | {"extra": {"sha256": "0" * 64}}),
            ("short hash", built | {"server-2025": {"sha256": "a" * 63}}),
            ("uppercase hash", built | {"server-2025": {"sha256": "A" * 64}}),
            ("non-hex hash", built | {"server-2025": {"sha256": "g" * 64}}),
            ("missing hash", built | {"server-2025": {"size": 1}}),
            ("not an object", ["server-2025"]),
            ("entry not an object", built | {"server-2025": new_hashes["server-2025"]}),
        ]
        for name, candidate in bad_cases:
            with self.subTest(name), self.assertRaises(ValueError):
                apply_hashes(self.config, candidate)

    def test_apply_hashes_cli_writes_catalog_atomically(self):
        new_hashes = {
            "server-2025": sha256(b"cli server").hexdigest(),
            "client-11": sha256(b"cli client").hexdigest(),
        }
        built_path = Path(self.temp.name) / "built.json"
        built_path.write_text(
            json.dumps({name: {"sha256": digest, "size": 1} for name, digest in new_hashes.items()}),
            encoding="utf-8",
        )
        catalog_path = Path(self.temp.name) / "environments.json"
        catalog_path.write_text(json.dumps(self.config, indent=2) + "\n", encoding="utf-8")
        os.chmod(catalog_path, 0o640)

        self.assertEqual(
            windows_images.main(["--apply-hashes", str(built_path), str(catalog_path)]),
            0,
        )
        saved = json.loads(catalog_path.read_text(encoding="utf-8"))
        for name, digest in new_hashes.items():
            self.assertEqual(saved["cape"]["managed"]["windows"]["images"][name]["sha256"], digest)
        self.assertEqual(stat.S_IMODE(catalog_path.stat().st_mode), 0o640)
        self.assertEqual(
            [path.name for path in Path(self.temp.name).iterdir() if path.name.startswith(".")],
            [],
        )

        # Invalid input reports failure and leaves the existing catalog untouched.
        before = catalog_path.read_bytes()
        built_path.write_text(json.dumps({"server-2025": {"sha256": "0" * 64}}), encoding="utf-8")
        self.assertEqual(
            windows_images.main(["--apply-hashes", str(built_path), str(catalog_path)]),
            1,
        )
        self.assertEqual(catalog_path.read_bytes(), before)

        # A rename failure removes the temporary file and preserves the catalog.
        built_path.write_text(
            json.dumps({name: {"sha256": digest, "size": 1} for name, digest in new_hashes.items()}),
            encoding="utf-8",
        )
        with patch("windows_images.os.replace", side_effect=OSError("rename failed")):
            self.assertEqual(
                windows_images.main(["--apply-hashes", str(built_path), str(catalog_path)]),
                1,
            )
        self.assertEqual(catalog_path.read_bytes(), before)
        self.assertEqual(
            [path.name for path in Path(self.temp.name).iterdir() if path.name.startswith(".")],
            [],
        )
