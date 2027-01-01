"""Stage and verify local CAPE Windows analysis images without trusting paths."""

import copy
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

from catalog import unique_fields


MANIFEST = ".verified.json"
PATH_PATTERN = re.compile(r"/app/windows/([a-z0-9][a-z0-9._-]{0,63})\.qcow2")
SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")
BLOCK = 1024 * 1024


def _image_path(image, root):
    path = image.get("path") if isinstance(image, dict) else None
    match = PATH_PATTERN.fullmatch(path) if isinstance(path, str) else None
    if not match:
        raise ValueError("Invalid Windows image path.")
    return root / (match[1] + ".qcow2")


def _require_safe_directory(root):
    try:
        info = os.lstat(root)
    except OSError as error:
        raise ValueError("The Windows image directory is missing.") from error
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("The Windows image directory must be a real directory, not a symlink.")
    if info.st_mode & 0o022:
        raise ValueError("The Windows image directory must not be group or world writable.")


def _require_safe_file(path, label):
    try:
        info = os.lstat(path)
    except OSError as error:
        raise ValueError(f"{label} is missing.") from error
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o222:
        raise ValueError(f"{label} must be a regular file that is not writable.")
    return info


def _hash_file(path, label):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise ValueError(f"{label} cannot be opened safely.") from error
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o222:
            raise ValueError(f"{label} must be a regular file that is not writable.")
        digest = sha256()
        size = 0
        while block := stream.read(BLOCK):
            digest.update(block)
            size += len(block)
    return digest.hexdigest(), size


def _images(config):
    try:
        images = config["cape"]["managed"]["windows"]["images"]
    except (KeyError, TypeError) as error:
        raise ValueError("Windows images are not configured.") from error
    if not isinstance(images, dict) or not images:
        raise ValueError("Windows images are not configured.")
    return images


def write_manifest(config, root, revision):
    root = Path(root)
    _require_safe_directory(root)
    entries = {}
    for name, image in _images(config).items():
        path = _image_path(image, root)
        label = f"Windows image {name}"
        _require_safe_file(path, label)
        digest, size = _hash_file(path, label)
        if digest != image.get("sha256"):
            raise ValueError(f"{label} SHA-256 does not match the catalog.")
        entries[name] = {"sha256": digest, "size": size}
    manifest = {"catalog_revision": revision, "images": entries}
    payload = json.dumps(manifest, sort_keys=True).encode() + b"\n"
    fd, temporary = tempfile.mkstemp(prefix=".verified-", dir=root)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o444)
        os.replace(temporary, root / MANIFEST)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return manifest


def verify_images(config, root, revision):
    root = Path(root)
    _require_safe_directory(root)
    path = root / MANIFEST
    _require_safe_file(path, "Windows image manifest")
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags), "r", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o222:
                raise ValueError("Windows image manifest must be a regular file that is not writable.")
            manifest = json.load(stream, object_pairs_hook=unique_fields)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        raise ValueError("Invalid Windows image manifest.") from error
    if (not isinstance(manifest, dict) or set(manifest) != {"catalog_revision", "images"}
            or manifest["catalog_revision"] != revision):
        raise ValueError("Windows image manifest does not match the catalog revision.")
    entries = manifest["images"]
    images = _images(config)
    if not isinstance(entries, dict) or set(entries) != set(images):
        raise ValueError("Windows image manifest does not match the configured images.")
    for name, image in images.items():
        entry = entries[name]
        if (not isinstance(entry, dict) or set(entry) != {"sha256", "size"}
                or not isinstance(entry["sha256"], str) or not isinstance(entry["size"], int)
                or isinstance(entry["size"], bool)):
            raise ValueError(f"Invalid manifest entry for Windows image {name}.")
        if entry["sha256"] != image.get("sha256"):
            raise ValueError(f"Windows image {name} SHA-256 does not match the catalog.")
        file_path = _image_path(image, root)
        file_info = _require_safe_file(file_path, f"Windows image {name}")
        if file_info.st_size != entry["size"]:
            raise ValueError(f"Windows image {name} size does not match the manifest.")


def apply_hashes(config, built):
    """Return a deep copy of the catalog with runtime-built Windows image hashes."""
    images = _images(config)
    if not isinstance(built, dict):
        raise ValueError("Built Windows image hashes are invalid.")
    if set(built) != set(images):
        raise ValueError("Built Windows images do not match the configured images.")
    for name in images:
        entry = built[name]
        if not isinstance(entry, dict):
            raise ValueError(f"Invalid built entry for Windows image {name}.")
        digest = entry.get("sha256")
        if not isinstance(digest, str) or not SHA256_PATTERN.fullmatch(digest):
            raise ValueError(f"Invalid built SHA-256 for Windows image {name}.")
        if "size" in entry:
            size = entry["size"]
            if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                raise ValueError(f"Invalid built size for Windows image {name}.")
    updated = copy.deepcopy(config)
    target_images = _images(updated)
    for name in images:
        if not isinstance(target_images[name], dict):
            raise ValueError(f"Invalid Windows image {name}.")
        target_images[name]["sha256"] = built[name]["sha256"]
    return updated


def _write_catalog(path, catalog):
    path = Path(path)
    payload = (json.dumps(catalog, indent=2) + "\n").encode()
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        mode = 0o644
    fd, temporary = tempfile.mkstemp(prefix=".runtime-catalog-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def main(argv=None):
    import argparse

    parser = argparse.ArgumentParser(description="Maintain staged Windows image metadata.")
    parser.add_argument(
        "--apply-hashes",
        nargs=2,
        metavar=("BUILT", "CATALOG"),
        required=True,
        help="Apply runtime-built image hashes to the catalog atomically.",
    )
    args = parser.parse_args(argv)
    built_path, catalog_path = args.apply_hashes
    try:
        with open(built_path, encoding="utf-8") as stream:
            built = json.load(stream, object_pairs_hook=unique_fields)
        with open(catalog_path, encoding="utf-8") as stream:
            catalog = json.load(stream, object_pairs_hook=unique_fields)
        updated = apply_hashes(catalog, built)
        _write_catalog(catalog_path, updated)
    except (OSError, ValueError) as error:
        print(f"windows_images: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
