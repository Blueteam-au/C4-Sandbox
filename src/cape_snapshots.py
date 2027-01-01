"""Manage immutable cached VM-state snapshots for managed Windows CAPE guests."""

import argparse
import copy
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys

from catalog import unique_fields
from environments import CONFIG, REVISION


SNAPSHOT_ROOT = Path("/vms")
SCHEMA = 1
MANIFEST = "manifest.json"
STAGING_PREFIX = ".build-"
SNAPSHOT_MARGIN_MIB = 8192
# The TPM/Secure Boot restore path stays disabled until live Windows 11
# validation proves deterministic cross-process TPM restore. Server 2025
# snapshots remain enabled; flip this to True after that validation gate.
TPM_SNAPSHOTS_ENABLED = False

BLOCK = 1024 * 1024
KEY_PATTERN = re.compile(r"[0-9a-f]{64}")
SHA256_PATTERN = re.compile(r"[0-9a-f]{64}")


class SnapshotError(ValueError):
    """A snapshot is missing, malformed, unsafe or incompatible with the host."""


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _root(root):
    return SNAPSHOT_ROOT if root is None else Path(root)


def _require_key(key):
    if not isinstance(key, str) or not KEY_PATTERN.fullmatch(key):
        raise SnapshotError("Invalid snapshot key.")
    return key


def _require_owner(info, label):
    if info.st_uid != os.geteuid():
        raise SnapshotError(f"{label} is not owned by the snapshot worker.")


def _require_private_root(info, label="Snapshot root"):
    if not stat.S_ISDIR(info.st_mode):
        raise SnapshotError(f"{label} must be a real directory.")
    _require_owner(info, label)
    if stat.S_IMODE(info.st_mode) != 0o700:
        raise SnapshotError(f"{label} must be private with mode 0700.")


def _require_private_directory(info, label):
    if not stat.S_ISDIR(info.st_mode):
        raise SnapshotError(f"{label} must be a real directory.")
    _require_owner(info, label)
    if stat.S_IMODE(info.st_mode) != 0o500:
        raise SnapshotError(f"{label} must be read-only with mode 0500.")


def _require_private_file(info, label):
    if not stat.S_ISREG(info.st_mode):
        raise SnapshotError(f"{label} must be a regular file.")
    _require_owner(info, label)
    if stat.S_IMODE(info.st_mode) != 0o400:
        raise SnapshotError(f"{label} must be read-only with mode 0400.")


def _sha256_file(path, label, *, safe=False):
    flags = os.O_RDONLY | (getattr(os, "O_NOFOLLOW", 0) if safe else 0)
    try:
        fd = os.open(path, flags)
    except OSError as error:
        raise SnapshotError(f"{label} cannot be opened.") from error
    digest = sha256()
    size = 0
    try:
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise SnapshotError(f"{label} must be a regular file.")
            while block := stream.read(BLOCK):
                digest.update(block)
                size += len(block)
    except OSError as error:
        raise SnapshotError(f"{label} cannot be read.") from error
    return digest.hexdigest(), size


def _sync_file(path, label):
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError as error:
        raise SnapshotError(f"{label} cannot be opened for syncing.") from error
    try:
        os.fsync(fd)
    except OSError as error:
        raise SnapshotError(f"{label} cannot be synced.") from error
    finally:
        os.close(fd)


def _sync_directory(path, label):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError as error:
        raise SnapshotError(f"{label} cannot be opened for syncing.") from error
    try:
        os.fsync(fd)
    except OSError as error:
        raise SnapshotError(f"{label} cannot be synced.") from error
    finally:
        os.close(fd)


def host_fingerprint(proc_cpuinfo=Path("/proc/cpuinfo"),
                     osrelease=Path("/proc/sys/kernel/osrelease"),
                     kvm_version=Path("/sys/module/kvm/version")):
    """Fingerprint the host CPU, kernel and KVM that constrain restored -cpu host state."""
    try:
        cpu_text = Path(proc_cpuinfo).read_text(encoding="utf-8", errors="replace")
    except OSError as error:
        raise SnapshotError("Host CPU information is unavailable.") from error
    try:
        kernel_release = Path(osrelease).read_text(encoding="utf-8", errors="replace").strip()
    except OSError as error:
        raise SnapshotError("Host kernel release is unavailable.") from error
    try:
        kvm = Path(kvm_version).read_text(encoding="utf-8", errors="replace").strip()
    except FileNotFoundError:
        kvm = ""
    except OSError as error:
        raise SnapshotError("Host KVM version is unavailable.") from error
    model = ""
    flags = set()
    for line in cpu_text.splitlines():
        name, separator, value = line.partition(":")
        if not separator:
            continue
        name = name.strip().lower()
        value = value.strip()
        if name == "model name" and not model:
            model = value
        elif name == "flags":
            flags.update(value.split())
    payload = {
        "cpu_model": model,
        "cpu_flags": sorted(flags),
        "kernel_release": kernel_release,
        "kvm_version": kvm,
    }
    return sha256(_canonical(payload).encode()).hexdigest()


def _version(command, label):
    try:
        completed = subprocess.run(
            [command, "--version"],
            capture_output=True,
            text=True,
            check=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise SnapshotError(f"{label} version is unavailable.") from error
    output = (completed.stdout or "").strip() or (completed.stderr or "").strip()
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines:
        raise SnapshotError(f"{label} version is unavailable.")
    return lines[0]


def tool_versions(qemu="qemu-system-x86_64", swtpm="swtpm"):
    return {
        "qemu": _version(qemu, "QEMU"),
        "swtpm": _version(swtpm, "swtpm"),
    }


def ovmf_digests():
    import cape_windows

    templates = {
        "code": cape_windows.OVMF_CODE,
        "code_secboot": cape_windows.OVMF_CODE_SECBOOT,
        "vars": cape_windows.OVMF_VARS,
        "vars_secboot": cape_windows.OVMF_VARS_SECBOOT,
    }
    return {
        name: _sha256_file(path, f"OVMF template {name}")[0]
        for name, path in templates.items()
    }


def _setting(settings, key, default=None):
    if isinstance(settings, dict):
        return settings.get(key, default)
    return getattr(settings, key, default)


def _seed_digest(seed):
    if seed is None:
        return None
    if isinstance(seed, str):
        return seed
    if isinstance(seed, (bytes, bytearray)):
        return sha256(bytes(seed)).hexdigest()
    try:
        payload = _canonical(seed).encode()
    except (TypeError, ValueError) as error:
        raise SnapshotError("Invalid snapshot seed.") from error
    return sha256(payload).hexdigest()


def snapshot_inputs(entry, settings, *, config=None, revision=None, root=None, host=None,
                    tools=None, ovmf=None, seed=None):
    """Build the canonical, host-scoped input metadata that determines a snapshot key."""
    if config is None:
        config = CONFIG
    if revision is None:
        revision = REVISION
    if root is None:
        import cape_windows

        root = cape_windows.ROOT
    del root  # The catalog image entry already records the immutable image identity.
    if not isinstance(entry, dict):
        raise SnapshotError("Invalid Windows CAPE environment.")
    profile_id = entry.get("profile")
    try:
        windows = config["cape"]["managed"]["windows"]
        row = windows["profiles"][profile_id]
        image_name = row["image"]
        image = windows["images"][image_name]
    except (KeyError, TypeError) as error:
        raise SnapshotError("Invalid Windows CAPE profile or image.") from error
    if not isinstance(row, dict) or not isinstance(image, dict):
        raise SnapshotError("Invalid Windows CAPE profile or image.")

    network = _setting(settings, "network", row.get("network"))
    vcpus = _setting(settings, "vcpus")
    memory_mib = _setting(settings, "memory_mib")
    resolution = _setting(settings, "resolution")
    if (not isinstance(vcpus, int) or isinstance(vcpus, bool) or vcpus < 1
            or not isinstance(memory_mib, int) or isinstance(memory_mib, bool) or memory_mib < 1
            or not isinstance(resolution, str) or not resolution
            or network not in ("offline", "web")):
        raise SnapshotError("Invalid Windows snapshot settings.")

    if seed is None:
        import cape_windows

        if isinstance(settings, dict):
            seed_settings = dict(settings)
            seed_settings.setdefault("network", network)
        else:
            seed_settings = settings
        payload = cape_windows.seed_payload(entry, seed_settings, config)
        seed_value = sha256(_canonical(payload).encode()).hexdigest()
    else:
        seed_value = _seed_digest(seed)

    return {
        "schema": SCHEMA,
        "catalog_revision": revision,
        "host": host_fingerprint() if host is None else host,
        "tools": tool_versions() if tools is None else copy.deepcopy(tools),
        "ovmf": ovmf_digests() if ovmf is None else copy.deepcopy(ovmf),
        "image": {"name": image_name, **copy.deepcopy(image)},
        "seed": seed_value,
        "network": network,
        "vcpus": vcpus,
        "memory_mib": memory_mib,
        "resolution": resolution,
    }


def snapshot_supported(image):
    """Return whether snapshots may be used for this Windows image."""
    if not isinstance(image, dict):
        raise SnapshotError("Invalid Windows image.")
    if image.get("tpm") and not TPM_SNAPSHOTS_ENABLED:
        return False
    return True


def snapshot_key(inputs):
    if not isinstance(inputs, dict):
        raise SnapshotError("Invalid snapshot inputs.")
    try:
        payload = _canonical(inputs).encode()
    except (TypeError, ValueError) as error:
        raise SnapshotError("Invalid snapshot inputs.") from error
    return sha256(payload).hexdigest()


def snapshot_path(key, root=None):
    _require_key(key)
    return _root(root) / key


def _entries(directory, prefix=""):
    entries = []
    for path in sorted(Path(directory).iterdir(), key=lambda item: item.name):
        relative = f"{prefix}{path.name}"
        try:
            info = os.lstat(path)
        except OSError as error:
            raise SnapshotError(f"Snapshot entry {relative} is unavailable.") from error
        if stat.S_ISDIR(info.st_mode):
            entries.append((relative, path, info, True))
            entries.extend(_entries(path, relative + "/"))
        elif stat.S_ISREG(info.st_mode):
            entries.append((relative, path, info, False))
        else:
            raise SnapshotError(f"Snapshot entry {relative} must be a regular file or directory.")
    return entries


def _restore_staging_modes(staging):
    try:
        for relative, path, info, is_directory in _entries(staging):
            if is_directory:
                os.chmod(path, 0o700)
        os.chmod(staging, 0o700)
        for relative, path, info, is_directory in _entries(staging):
            if not is_directory:
                os.chmod(path, 0o600)
    except (OSError, SnapshotError):
        pass


def commit_snapshot(staging, root, key, inputs):
    """Flush, hash, permission and atomically rename a snapshot staging directory."""
    staging = Path(staging)
    root = _root(root)
    _require_key(key)
    if not isinstance(inputs, dict):
        raise SnapshotError("Invalid snapshot inputs.")
    if snapshot_key(inputs) != key:
        raise SnapshotError("Snapshot key does not match the snapshot inputs.")
    try:
        staging_info = os.lstat(staging)
    except OSError as error:
        raise SnapshotError("Snapshot staging directory is missing.") from error
    if not stat.S_ISDIR(staging_info.st_mode):
        raise SnapshotError("Snapshot staging must be a real directory.")
    try:
        root_info = os.lstat(root)
    except OSError as error:
        raise SnapshotError("Snapshot root is missing.") from error
    _require_private_root(root_info)
    final = snapshot_path(key, root)
    if final.exists() or final.is_symlink():
        raise SnapshotError("Snapshot already exists.")

    entries = _entries(staging)
    files = {}
    for relative, path, info, is_directory in entries:
        if is_directory:
            continue
        if relative == MANIFEST:
            raise SnapshotError("Snapshot staging contains a reserved manifest.")
        digest, size = _sha256_file(path, f"Snapshot file {relative}", safe=True)
        files[relative] = {"size": size, "sha256": digest}
    manifest = {
        "schema": SCHEMA,
        "key": key,
        "inputs": copy.deepcopy(inputs),
        "files": files,
    }
    payload = (json.dumps(manifest, sort_keys=True) + "\n").encode()
    manifest_path = staging / MANIFEST
    try:
        fd = os.open(manifest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    except OSError as error:
        raise SnapshotError("Snapshot manifest cannot be created.") from error
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        for relative, path, info, is_directory in entries:
            if not is_directory:
                _sync_file(path, f"Snapshot file {relative}")
        for relative, path, info, is_directory in entries:
            if not is_directory:
                os.chmod(path, 0o400)
        os.chmod(manifest_path, 0o400)
        directories = [path for _, path, _, is_directory in entries if is_directory]
        for path in sorted(directories, key=lambda item: len(item.parts), reverse=True):
            os.chmod(path, 0o500)
        _sync_directory(staging, "Snapshot staging directory")
        try:
            os.replace(staging, final)
        except OSError as error:
            _restore_staging_modes(staging)
            raise SnapshotError("Snapshot could not be committed atomically.") from error
        try:
            os.chmod(final, 0o500)
            _sync_directory(final, "Snapshot directory")
            _sync_directory(root, "Snapshot root")
        except (OSError, SnapshotError):
            pass
    except BaseException:
        _restore_staging_modes(staging)
        raise
    return manifest


def _read_manifest(path):
    try:
        info = os.lstat(path)
    except OSError as error:
        raise SnapshotError("Snapshot manifest is missing.") from error
    _require_private_file(info, "Snapshot manifest")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        with os.fdopen(os.open(path, flags), "r", encoding="utf-8") as stream:
            _require_private_file(os.fstat(stream.fileno()), "Snapshot manifest")
            return json.load(stream, object_pairs_hook=unique_fields)
    except SnapshotError:
        raise
    except (OSError, ValueError) as error:
        raise SnapshotError("Invalid snapshot manifest.") from error


def _safe_relative(name):
    if (not isinstance(name, str) or not name or name.startswith("/") or "\\" in name
            or name == MANIFEST):
        return False
    parts = name.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def verify_snapshot(key, root=None, *, verify_hashes=False):
    """Validate a committed snapshot's metadata and optionally its full hashes."""
    _require_key(key)
    root = _root(root)
    try:
        root_info = os.lstat(root)
    except OSError as error:
        raise SnapshotError("Snapshot root is missing.") from error
    _require_private_root(root_info)
    final = snapshot_path(key, root)
    try:
        snapshot_info = os.lstat(final)
    except OSError as error:
        raise SnapshotError("Snapshot is missing.") from error
    if not stat.S_ISDIR(snapshot_info.st_mode):
        raise SnapshotError("Snapshot must be a real directory.")
    manifest = _read_manifest(final / MANIFEST)
    if (not isinstance(manifest, dict)
            or set(manifest) != {"schema", "key", "inputs", "files"}):
        raise SnapshotError("Invalid snapshot manifest.")
    if type(manifest["schema"]) is not int or manifest["schema"] != SCHEMA:
        raise SnapshotError("Unsupported snapshot schema.")
    if manifest["key"] != key:
        raise SnapshotError("Snapshot manifest key does not match.")
    if not isinstance(manifest["inputs"], dict) or not isinstance(manifest["files"], dict):
        raise SnapshotError("Invalid snapshot manifest.")
    if snapshot_key(manifest["inputs"]) != key:
        raise SnapshotError("Snapshot manifest inputs do not match the snapshot key.")

    expected = manifest["files"]
    for relative, entry in expected.items():
        if not _safe_relative(relative):
            raise SnapshotError("Invalid snapshot file name.")
        if (not isinstance(entry, dict) or set(entry) != {"size", "sha256"}
                or not isinstance(entry["size"], int) or isinstance(entry["size"], bool)
                or entry["size"] < 0
                or not isinstance(entry["sha256"], str)
                or not SHA256_PATTERN.fullmatch(entry["sha256"])):
            raise SnapshotError(f"Invalid snapshot manifest entry for {relative}.")

    actual = {}

    def walk(directory, prefix):
        info = os.lstat(directory)
        _require_private_directory(info, "Snapshot directory")
        try:
            children = sorted(Path(directory).iterdir(), key=lambda item: item.name)
        except OSError as error:
            raise SnapshotError("Snapshot directory cannot be read.") from error
        for child in children:
            relative = f"{prefix}{child.name}"
            try:
                child_info = os.lstat(child)
            except OSError as error:
                raise SnapshotError(f"Snapshot entry {relative} is unavailable.") from error
            if stat.S_ISDIR(child_info.st_mode):
                walk(child, relative + "/")
            elif stat.S_ISREG(child_info.st_mode):
                if relative == MANIFEST:
                    continue
                _require_private_file(child_info, f"Snapshot file {relative}")
                if relative not in expected:
                    raise SnapshotError(f"Unexpected snapshot file {relative}.")
                actual[relative] = (child, child_info)
            else:
                raise SnapshotError(f"Snapshot entry {relative} must be a regular file.")

    walk(final, "")
    for relative in sorted(expected):
        entry = expected[relative]
        if relative not in actual:
            raise SnapshotError(f"Snapshot file {relative} is missing.")
        path, info = actual[relative]
        if info.st_size != entry["size"]:
            raise SnapshotError(f"Snapshot file {relative} size does not match.")
        if verify_hashes:
            digest, _ = _sha256_file(path, f"Snapshot file {relative}", safe=True)
            if digest != entry["sha256"]:
                raise SnapshotError(f"Snapshot file {relative} SHA-256 does not match.")
    return manifest


def _force_remove(path):
    info = os.lstat(path)
    if stat.S_ISDIR(info.st_mode):
        os.chmod(path, 0o700)
        for child in path.iterdir():
            _force_remove(child)
        os.rmdir(path)
    else:
        os.unlink(path)


def invalidate_snapshot(key, root=None):
    """Remove one snapshot, if present, without following symlinks."""
    _require_key(key)
    path = snapshot_path(key, root)
    try:
        os.lstat(path)
    except FileNotFoundError:
        return
    except OSError as error:
        raise SnapshotError("Snapshot cannot be inspected.") from error
    try:
        _force_remove(path)
    except OSError as error:
        raise SnapshotError("Snapshot could not be removed.") from error


def cleanup_staging(root=None):
    """Remove orphaned staging directories left by interrupted snapshot builds."""
    root = _root(root)
    try:
        info = os.lstat(root)
    except OSError:
        return
    if not stat.S_ISDIR(info.st_mode):
        return
    try:
        children = list(Path(root).iterdir())
    except OSError:
        return
    for child in children:
        if not child.name.startswith(STAGING_PREFIX):
            continue
        try:
            _force_remove(child)
        except OSError:
            continue


def usable_snapshot_root(root=None):
    root = _root(root)
    try:
        info = os.lstat(root)
    except OSError:
        return False
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        return False
    if stat.S_IMODE(info.st_mode) != 0o700:
        return False
    if not os.access(root, os.W_OK | os.X_OK):
        return False
    try:
        if os.statvfs(root).f_flag & getattr(os, "ST_RDONLY", 0):
            return False
    except OSError:
        return False
    probe = root / f".probe-{secrets.token_hex(8)}"
    try:
        fd = os.open(
            probe,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except OSError:
        return False
    try:
        os.close(fd)
    except OSError:
        pass
    try:
        os.unlink(probe)
    except OSError:
        return False
    return True


def check_snapshot_space(root, memory_mib):
    if not isinstance(memory_mib, int) or isinstance(memory_mib, bool) or memory_mib < 0:
        raise SnapshotError("Invalid snapshot memory budget.")
    try:
        free = shutil.disk_usage(root).free
    except OSError:
        return False
    return free >= (memory_mib + SNAPSHOT_MARGIN_MIB) * 1024**2


def _snapshot_keys(root):
    try:
        info = os.lstat(root)
    except OSError:
        return []
    if not stat.S_ISDIR(info.st_mode):
        return []
    try:
        names = [child.name for child in Path(root).iterdir()]
    except OSError:
        return []
    return sorted(name for name in names if KEY_PATTERN.fullmatch(name))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Maintain cached Windows VM snapshots.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list", help="List snapshot keys.")
    verify = commands.add_parser("verify", help="Verify snapshot metadata and optionally hashes.")
    verify.add_argument("--hashes", action="store_true", help="Also verify full file SHA-256 hashes.")
    remove = commands.add_parser("remove", help="Remove one snapshot key.")
    remove.add_argument("key")
    commands.add_parser("prune", help="Remove snapshots that do not match this host and catalog.")
    args = parser.parse_args(argv)
    root = SNAPSHOT_ROOT

    if args.command == "list":
        for key in _snapshot_keys(root):
            print(key)
        return 0

    if args.command == "verify":
        result = 0
        for key in _snapshot_keys(root):
            try:
                verify_snapshot(key, root, verify_hashes=args.hashes)
            except SnapshotError as error:
                print(f"{key}: {error}", file=sys.stderr)
                result = 1
            else:
                print(f"{key}: ok")
        return result

    if args.command == "remove":
        try:
            invalidate_snapshot(args.key, root)
        except SnapshotError as error:
            print(str(error), file=sys.stderr)
            return 1
        print(f"removed {args.key}")
        return 0

    if args.command == "prune":
        keys = _snapshot_keys(root)
        if not keys:
            return 0
        try:
            current_host = host_fingerprint()
            current_tools = tool_versions()
            current_ovmf = ovmf_digests()
        except SnapshotError as error:
            print(str(error), file=sys.stderr)
            return 1
        result = 0
        for key in keys:
            try:
                manifest = verify_snapshot(key, root)
            except SnapshotError:
                try:
                    invalidate_snapshot(key, root)
                except SnapshotError as error:
                    print(str(error), file=sys.stderr)
                    result = 1
                    continue
                print(f"removed {key}")
                continue
            inputs = manifest["inputs"]
            if (inputs.get("catalog_revision") != REVISION
                    or inputs.get("host") != current_host
                    or inputs.get("tools") != current_tools
                    or inputs.get("ovmf") != current_ovmf):
                try:
                    invalidate_snapshot(key, root)
                except SnapshotError as error:
                    print(str(error), file=sys.stderr)
                    result = 1
                    continue
                print(f"removed {key}")
        return result

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
