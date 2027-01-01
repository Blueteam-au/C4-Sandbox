"""Prepare per-job local QEMU resources for managed Windows CAPE analysis."""

import asyncio
from contextlib import suppress
import copy
from ipaddress import IPv4Network
import inspect
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from cape_qmp import QMP, QMPError, incoming_uri
from cape_snapshots import (
    SNAPSHOT_ROOT,
    STAGING_PREFIX,
    SnapshotError,
    check_snapshot_space,
    cleanup_staging,
    commit_snapshot,
    invalidate_snapshot,
    snapshot_inputs,
    snapshot_key,
    snapshot_path,
    snapshot_supported,
    usable_snapshot_root,
    verify_snapshot,
)
from catalog import SETTING_KEYS, Settings
from environments import CAPE, CONFIG, MAX_FILE, PROFILES, REVISION
from windows_images import verify_images


ROOT = Path("/app/windows")
OVMF_CODE = Path("/usr/share/OVMF/OVMF_CODE_4M.fd")
OVMF_CODE_SECBOOT = Path("/usr/share/OVMF/OVMF_CODE_4M.secboot.fd")
OVMF_VARS = Path("/usr/share/OVMF/OVMF_VARS_4M.fd")
OVMF_VARS_SECBOOT = Path("/usr/share/OVMF/OVMF_VARS_4M.ms.fd")
CONTROL_MAC = "52:54:00:12:34:56"
WEB_MAC = "52:54:00:12:34:57"
SANDBOX = "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"
AGENT_PORT = 8000
PROCESS_STOP_TIMEOUT = 3.0
PROCESS_QUIT_TIMEOUT = 10.0


def _setting(settings, key, default=None):
    if isinstance(settings, dict):
        return settings.get(key, default)
    return getattr(settings, key, default)


def verify_guest_images(config=CONFIG, root=ROOT, revision=REVISION):
    verify_images(config, root, revision)


def seed_payload(entry, settings, config=CONFIG):
    managed = config["cape"]["managed"]
    link = IPv4Network(managed["control_cidr"])
    payload = {
        "controller": str(link[1]),
        "result_port": managed["result_port"],
        "machine": entry["machine"],
        "address": str(link[2]),
        "prefix": link.prefixlen,
        "web": None,
        "license": copy.deepcopy(managed["windows"].get("license", {})),
    }
    if _setting(settings, "network") == "web":
        lan = IPv4Network(config["linux"]["guest_cidr"])
        payload["web"] = {
            "address": str(lan[15]),
            "prefix": lan.prefixlen,
            "gateway": str(lan[2]),
            "dns": list(config["web"]["dns"]),
        }
    return payload


def make_seed(job_dir, payload):
    job_dir = Path(job_dir)
    seed = job_dir / "seed.iso"
    with TemporaryDirectory(prefix="c4-seed-", dir=job_dir) as temporary:
        json_path = Path(temporary) / "c4.json"
        json_path.write_text(json.dumps(payload), encoding="utf-8")
        subprocess.run(
            ["genisoimage", "-quiet", "-output", str(seed), "-volid", "C4SEED",
             "-joliet", "-rock", str(json_path)],
            check=True,
        )
    return seed


def check_free_space(work, disk_gib):
    if shutil.disk_usage(work).free < (disk_gib + 8) * 1024**3:
        raise ValueError("Insufficient space for Windows overlay.")


def display_path(work=Path("/work")):
    return Path(work) / "windows-guest" / "display"


def retarget_capture(work, task_id):
    """Point the web adapter capture into CAPEv2's per-task analysis directory."""
    vm = Path(work) / "vm.json"
    command = json.loads(vm.read_bytes())
    target = Path(work) / "storage" / "analyses" / str(task_id) / "dump.pcap"
    changed = False
    for index, argument in enumerate(command):
        if not isinstance(argument, str) or not argument.startswith("filter-dump,"):
            continue
        parts = argument.split(",")
        for position, part in enumerate(parts):
            if part.startswith("file="):
                parts[position] = f"file={target}"
                replaced = ",".join(parts)
                if replaced != argument:
                    command[index] = replaced
                    changed = True
                break
    if changed:
        vm.write_text(json.dumps(command), encoding="utf-8")


def _validate_image(image):
    firmware = image.get("firmware")
    secure_boot = bool(image.get("secure_boot"))
    tpm = bool(image.get("tpm"))
    if firmware not in ("bios", "uefi"):
        raise ValueError("Unsupported Windows firmware.")
    if (secure_boot or tpm) and firmware != "uefi":
        raise ValueError("Secure Boot and TPM require UEFI firmware.")
    if image.get("kind") == "client" and (firmware != "uefi" or not secure_boot or not tpm):
        raise ValueError("Windows client images require UEFI, Secure Boot and TPM.")


def qemu_command(job_dir, profile, settings, image, seed, *, ovmf_vars, swtpm_socket,
                 config=CONFIG, display=None, capture=None, qmp=None, incoming=None):
    job_dir = Path(job_dir)
    seed = Path(seed)
    _validate_image(image)
    secure_boot = bool(image.get("secure_boot"))
    resolution = _setting(settings, "resolution")
    try:
        width, height = resolution.split("x")
    except (AttributeError, ValueError) as error:
        raise ValueError("Invalid Windows guest resolution.") from error
    display = job_dir / "display" if display is None else Path(display)
    capture = job_dir / "dump.pcap" if capture is None else Path(capture)
    machine = "q35,accel=kvm,smm=on" if secure_boot else "q35,accel=kvm"
    command = [
        "qemu-system-x86_64", "-no-user-config", "-nodefaults", "-no-reboot",
        "-machine", machine, "-cpu", "host",
        "-m", str(_setting(settings, "memory_mib")), "-smp", str(_setting(settings, "vcpus")),
        "-sandbox", SANDBOX,
        "-display", "none", "-vnc", f"unix:{display}",
        "-device", f"VGA,xres={width},yres={height}",
        "-drive", f"file={job_dir}/overlay.qcow2,if=virtio,format=qcow2",
    ]
    if qmp is not None:
        command.extend(["-qmp", f"unix:{Path(qmp)},server=on,wait=off"])
    if incoming is not None:
        uri = incoming_uri(incoming) if isinstance(incoming, Path) else incoming
        if not isinstance(uri, str) or not uri:
            raise ValueError("Invalid QEMU incoming migration URI.")
        command.extend(["-incoming", uri])
    if image.get("firmware") == "uefi":
        if ovmf_vars is None:
            raise ValueError("UEFI firmware requires OVMF variables.")
        code = OVMF_CODE_SECBOOT if secure_boot else OVMF_CODE
        if secure_boot:
            # Debian's secboot OVMF requires SMM and a secure pflash mapping.
            command.extend(["-global", "driver=cfi.pflash01,property=secure,value=on"])
        command.extend([
            "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
            "-drive", f"if=pflash,format=raw,file={ovmf_vars}",
        ])
    if image.get("tpm"):
        if swtpm_socket is None:
            raise ValueError("TPM requires a swtpm socket.")
        command.extend([
            "-chardev", f"socket,id=swtpm,path={swtpm_socket}",
            "-tpmdev", "emulator,id=tpm0,chardev=swtpm",
            "-device", "tpm-crb,tpmdev=tpm0",
        ])
    command.extend([
        "-netdev", "tap,id=control,ifname=c4ctl,script=no,downscript=no",
        "-device", f"virtio-net-pci,netdev=control,mac={CONTROL_MAC}",
    ])
    network = _setting(settings, "network", getattr(profile, "network", None))
    if network == "web":
        lan = IPv4Network(config["linux"]["guest_cidr"])
        command.extend([
            "-netdev", f"user,id=web,net={lan},ipv6=off",
            "-device", f"virtio-net-pci,netdev=web,mac={WEB_MAC}",
            "-object", f"filter-dump,id=pcap,netdev=web,file={capture}",
        ])
    command.extend(["-drive", f"file={seed},media=cdrom,readonly=on"])
    return command


def _remove(path):
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)


def _force_remove(path):
    path = Path(path)
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or not path.is_dir():
        path.unlink(missing_ok=True)
        return
    os.chmod(path, 0o700)
    for child in path.iterdir():
        _force_remove(child)
    path.rmdir()


def _managed_request(entry, settings, config, profiles):
    if not isinstance(entry, dict) or entry.get("platform") != "windows":
        raise ValueError("Invalid Windows CAPE environment.")
    profile_id = entry.get("profile")
    profile = profiles.get(profile_id) if isinstance(profiles, dict) else None
    if (profile is None or getattr(profile, "pool", None) != "windows-cape"
            or getattr(profile, "id", profile_id) != profile_id):
        raise ValueError("Choose a local Windows CAPE profile.")
    if not isinstance(settings, dict):
        raise ValueError("Incomplete CAPEv2 settings.")
    settings = dict(settings)
    settings.setdefault("network", getattr(profile, "network", None))
    managed = config["cape"]["managed"]
    windows = managed["windows"]
    row = windows["profiles"].get(profile_id)
    if not isinstance(row, dict):
        raise ValueError("Windows profile is not configured.")
    image_name = row.get("image")
    image = windows["images"].get(image_name)
    if (not isinstance(image, dict) or getattr(profile, "image", image_name) != image_name):
        raise ValueError("Windows profile and image do not match.")
    return profile, settings, image, managed, row


def _verify_snapshot_layout(snapshot_dir, manifest, image):
    files = manifest["files"]
    required = {"disk.qcow2", "state.bin"}
    if image["firmware"] == "uefi":
        required.add("ovmf_vars.fd")
    if not required <= set(files):
        raise SnapshotError("Snapshot is missing required files.")
    if image.get("tpm"):
        tpm = snapshot_dir / "tpm"
        if not tpm.is_dir() or tpm.is_symlink():
            raise SnapshotError("Snapshot TPM state is missing.")


def _copy_private_tree(source, target):
    shutil.copytree(source, target)
    for directory, _, files in os.walk(target):
        os.chmod(directory, 0o700)
        for name in files:
            os.chmod(Path(directory) / name, 0o600)


def prepare_job(name, sample, entry, verifier, *, work=Path("/work"), config=CONFIG, profiles=PROFILES,
                root=None, revision=None, snapshot=None, snapshots_root=SNAPSHOT_ROOT):
    if not isinstance(entry, dict) or entry.get("platform") != "windows":
        raise ValueError("Invalid Windows CAPE environment.")
    profile_id = entry.get("profile")
    profile = profiles.get(profile_id) if isinstance(profiles, dict) else None
    if (profile is None or getattr(profile, "pool", None) != "windows-cape"
            or getattr(profile, "id", profile_id) != profile_id):
        raise ValueError("Choose a local Windows CAPE profile.")
    if (not isinstance(name, str) or not name or not name.isprintable()
            or "/" in name or "\\" in name or name in (".", "..")):
        raise ValueError("Invalid sample name.")
    if not isinstance(sample, (bytes, bytearray)) or not sample or len(sample) > MAX_FILE:
        raise ValueError("Invalid sample.")
    settings = entry.get("settings")
    if not isinstance(settings, dict):
        raise ValueError("Incomplete CAPEv2 settings.")
    settings = dict(settings)
    settings.setdefault("network", getattr(profile, "network", None))

    managed = config["cape"]["managed"]
    windows = managed["windows"]
    row = windows["profiles"].get(profile_id)
    if not isinstance(row, dict):
        raise ValueError("Windows profile is not configured.")
    image_name = row.get("image")
    image = windows["images"].get(image_name)
    if (not isinstance(image, dict) or getattr(profile, "image", image_name) != image_name):
        raise ValueError("Windows profile and image do not match.")

    root = Path(ROOT if root is None else root)
    verify_guest_images(config, root, REVISION if revision is None else revision)
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    check_free_space(work, image["disk_gib"])

    snapshot_dir = None
    if snapshot is not None:
        try:
            manifest = verify_snapshot(snapshot, snapshots_root)
            snapshot_dir = snapshot_path(snapshot, snapshots_root)
            _verify_snapshot_layout(snapshot_dir, manifest, image)
        except SnapshotError:
            with suppress(SnapshotError):
                invalidate_snapshot(snapshot, snapshots_root)
            raise
        expected_inputs = snapshot_inputs(
            entry, settings, config=config,
            revision=REVISION if revision is None else revision, root=root,
        )
        if snapshot != snapshot_key(expected_inputs) or manifest["inputs"] != expected_inputs:
            with suppress(SnapshotError):
                invalidate_snapshot(snapshot, snapshots_root)
            raise SnapshotError("Snapshot does not match this Windows request.")

    job_dir = work / "windows-guest"
    _remove(job_dir)
    job_dir.mkdir()
    input_file = work / "input" / name
    try:
        input_dir = work / "input"
        input_dir.mkdir(parents=True, exist_ok=True)
        input_file.write_bytes(sample)
        base = (root / Path(image["path"]).name if snapshot_dir is None
                else snapshot_dir / "disk.qcow2")
        try:
            subprocess.run(
                ["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", str(base),
                 str(job_dir / "overlay.qcow2")],
                check=True,
            )
        except subprocess.CalledProcessError as error:
            if snapshot_dir is None:
                raise
            with suppress(SnapshotError):
                invalidate_snapshot(snapshot, snapshots_root)
            raise SnapshotError("Snapshot disk cannot be restored.") from error
        ovmf_vars = swtpm_socket = None
        if image["firmware"] == "uefi":
            ovmf_vars = job_dir / "OVMF_VARS.fd"
            if snapshot_dir is None:
                template = OVMF_VARS_SECBOOT if image.get("secure_boot") else OVMF_VARS
                source = template
            else:
                source = snapshot_dir / "ovmf_vars.fd"
            try:
                shutil.copyfile(source, ovmf_vars)
            except OSError as error:
                if snapshot_dir is not None:
                    with suppress(SnapshotError):
                        invalidate_snapshot(snapshot, snapshots_root)
                    raise SnapshotError("Snapshot OVMF variables cannot be restored.") from error
                raise
            os.chmod(ovmf_vars, 0o600)
        if image.get("tpm"):
            swtpm_socket = job_dir / "swtpm.sock"
            if snapshot_dir is not None:
                try:
                    _copy_private_tree(snapshot_dir / "tpm", job_dir / "tpm")
                except OSError as error:
                    with suppress(SnapshotError):
                        invalidate_snapshot(snapshot, snapshots_root)
                    raise SnapshotError("Snapshot TPM state cannot be restored.") from error
        seed = make_seed(job_dir, seed_payload(entry, settings, config))
        incoming = snapshot_dir / "state.bin" if snapshot_dir is not None else None
        command = qemu_command(job_dir, profile, settings, image, seed,
                               ovmf_vars=ovmf_vars, swtpm_socket=swtpm_socket, config=config,
                               incoming=incoming)
        (work / "vm.json").write_text(json.dumps(command), encoding="utf-8")
    except BaseException:
        shutil.rmtree(job_dir, ignore_errors=True)
        input_file.unlink(missing_ok=True)
        raise

    link = IPv4Network(managed["control_cidr"])
    lan = IPv4Network(config["linux"]["guest_cidr"])
    return {
        "display": str(display_path(work)),
        "ip": str(link[2]),
        "capture_ip": str(lan[15]),
        "http_ports": [80],
        "platform": "windows",
    }


def start_swtpm(job_dir):
    job_dir = Path(job_dir)
    state = job_dir / "tpm"
    state.mkdir(mode=0o700, exist_ok=True)
    os.chmod(state, 0o700)
    return subprocess.Popen([
        "swtpm", "socket", "--tpm2",
        "--tpmstate", f"dir={state}",
        "--ctrl", f"type=unixio,path={job_dir / 'swtpm.sock'}",
        "--flags", "not-need-init,startup-clear",
    ])


def stop_swtpm(process):
    with suppress(ProcessLookupError):
        process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        with suppress(ProcessLookupError):
            process.kill()
        process.wait()


async def _close_probe_writer(writer):
    writer.close()
    with suppress(Exception):
        result = writer.wait_closed()
        if inspect.isawaitable(result):
            await result


async def _probe_guest(ip, port, display):
    _, writer = await asyncio.open_connection(ip, port)
    await _close_probe_writer(writer)
    _, display_writer = await asyncio.open_unix_connection(str(display))
    await _close_probe_writer(display_writer)


async def wait_guest_ready(ip, port, display, timeout, *, poll=0.5, settle=2.0):
    """Wait for the guest agent TCP port and VNC display socket, then settle."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    display = Path(display)
    last_error = None
    while True:
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise TimeoutError("Windows guest did not become ready.") from last_error
        try:
            async with asyncio.timeout(remaining):
                await _probe_guest(ip, port, display)
        except (OSError, TimeoutError) as error:
            last_error = error
        else:
            if settle > 0:
                await asyncio.sleep(settle)
            return
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise TimeoutError("Windows guest did not become ready.") from last_error
        await asyncio.sleep(min(poll, remaining))


async def _terminate_process(process, timeout=None):
    if process.returncode is not None:
        return
    timeout = PROCESS_STOP_TIMEOUT if timeout is None else timeout
    with suppress(ProcessLookupError):
        process.terminate()
    try:
        await asyncio.wait_for(process.wait(), timeout)
    except TimeoutError:
        with suppress(ProcessLookupError):
            process.kill()
        await process.wait()


async def _wait_after_quit(process):
    if process.returncode is not None:
        return process.returncode
    try:
        return await asyncio.wait_for(process.wait(), PROCESS_QUIT_TIMEOUT)
    except TimeoutError:
        await _terminate_process(process)
        return process.returncode if process.returncode is not None else -1


def _boot_timeout(profile, config, profile_id):
    value = getattr(profile, "boot_timeout", None)
    if value is None:
        try:
            value = config["cape"]["managed"]["windows"]["profiles"][profile_id]["boot_timeout"]
        except (KeyError, TypeError) as error:
            raise SnapshotError("Windows profile boot timeout is unavailable.") from error
    if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
        raise SnapshotError("Invalid Windows profile boot timeout.")
    return value


async def build_snapshot(entry, settings, *, config=CONFIG, profiles=PROFILES, revision=REVISION,
                         root=ROOT, work=Path("/work"), snapshots_root=SNAPSHOT_ROOT, timeout=None):
    profile, settings, image, managed, _ = _managed_request(entry, settings, config, profiles)
    _validate_image(image)
    if not snapshot_supported(image):
        raise SnapshotError("Snapshots are not supported for this Windows image.")
    snapshots_root = Path(snapshots_root)
    if not usable_snapshot_root(snapshots_root):
        raise SnapshotError("Snapshot store is unavailable.")
    if not check_snapshot_space(snapshots_root, _setting(settings, "memory_mib")):
        raise SnapshotError("Insufficient space for Windows snapshot.")
    timeout = _boot_timeout(profile, config, entry.get("profile")) if timeout is None else timeout
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or timeout <= 0:
        raise SnapshotError("Invalid Windows snapshot timeout.")

    inputs = snapshot_inputs(entry, settings, config=config, revision=revision, root=root)
    key = snapshot_key(inputs)
    staging = snapshots_root / f"{STAGING_PREFIX}{secrets.token_hex(8)}"
    staging.mkdir(mode=0o700)
    build_dir = staging / "build"
    build_dir.mkdir(mode=0o700)
    qemu = None
    swtpm = None
    try:
        base = Path(root) / Path(image["path"]).name
        subprocess.run(
            ["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", str(base),
             str(build_dir / "overlay.qcow2")],
            check=True,
        )
        ovmf_vars = None
        if image["firmware"] == "uefi":
            ovmf_vars = build_dir / "OVMF_VARS.fd"
            template = OVMF_VARS_SECBOOT if image.get("secure_boot") else OVMF_VARS
            shutil.copyfile(template, ovmf_vars)
            os.chmod(ovmf_vars, 0o600)
        swtpm_socket = None
        if image.get("tpm"):
            swtpm = start_swtpm(build_dir)
            swtpm_socket = build_dir / "swtpm.sock"
        seed = make_seed(build_dir, seed_payload(entry, settings, config))
        display = build_dir / "display"
        command = qemu_command(
            build_dir, profile, settings, image, seed,
            ovmf_vars=ovmf_vars, swtpm_socket=swtpm_socket, config=config,
            display=display, qmp=build_dir / "qmp.sock",
        )
        try:
            qemu = await asyncio.create_subprocess_exec(
                *command,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
        except OSError as error:
            raise SnapshotError("Windows snapshot builder QEMU could not start.") from error
        link = IPv4Network(managed["control_cidr"])
        state = build_dir / "state.bin"
        try:
            async with asyncio.timeout(timeout):
                await wait_guest_ready(str(link[2]), AGENT_PORT, display, timeout)
            async with QMP(build_dir / "qmp.sock") as qmp:
                await qmp.save_state(state)
                await qmp.quit()
        except TimeoutError as error:
            raise SnapshotError("Windows snapshot guest did not become ready in time.") from error
        except QMPError as error:
            raise SnapshotError(f"Could not save Windows snapshot state: {error}") from error
        returncode = await _wait_after_quit(qemu)
        qemu = None
        if returncode != 0:
            raise SnapshotError("Windows snapshot builder QEMU exited abnormally.")
        if swtpm is not None:
            stop_swtpm(swtpm)
            swtpm = None
        if not state.is_file() or state.stat().st_size == 0:
            raise SnapshotError("Windows snapshot state is missing.")
        os.replace(build_dir / "overlay.qcow2", staging / "disk.qcow2")
        os.replace(state, staging / "state.bin")
        if ovmf_vars is not None:
            os.replace(ovmf_vars, staging / "ovmf_vars.fd")
        if image.get("tpm"):
            os.replace(build_dir / "tpm", staging / "tpm")
        shutil.rmtree(build_dir)
        commit_snapshot(staging, snapshots_root, key, inputs)
        return key
    except SnapshotError:
        raise
    except subprocess.CalledProcessError as error:
        raise SnapshotError("Windows snapshot disk could not be created.") from error
    except OSError as error:
        raise SnapshotError("Windows snapshot build failed.") from error
    finally:
        try:
            if qemu is not None and qemu.returncode is None:
                with suppress(Exception):
                    await _terminate_process(qemu)
        finally:
            if swtpm is not None:
                with suppress(Exception):
                    stop_swtpm(swtpm)
            if staging.exists():
                with suppress(OSError):
                    _force_remove(staging)


def _log_cold_boot(reason):
    # Keep fallback diagnostics generic and local: no paths, secrets or license values.
    print(f"cape_windows: Windows snapshot fallback ({reason}); using cold boot.", file=sys.stderr)


async def ensure_snapshot(entry, settings, *, progress=None, config=CONFIG, profiles=PROFILES,
                          revision=REVISION, root=ROOT, work=Path("/work"),
                          snapshots_root=SNAPSHOT_ROOT, timeout=None):
    _profile, settings, image, _managed, _row = _managed_request(entry, settings, config, profiles)
    _validate_image(image)
    if not snapshot_supported(image):
        _log_cold_boot("TPM snapshots disabled")
        return None
    snapshots_root = Path(snapshots_root)
    if not usable_snapshot_root(snapshots_root):
        _log_cold_boot("snapshot store unavailable")
        return None
    if not check_snapshot_space(snapshots_root, _setting(settings, "memory_mib")):
        _log_cold_boot("insufficient snapshot space")
        return None
    inputs = snapshot_inputs(entry, settings, config=config, revision=revision, root=root)
    key = snapshot_key(inputs)
    try:
        verify_snapshot(key, snapshots_root)
    except SnapshotError:
        with suppress(SnapshotError):
            invalidate_snapshot(key, snapshots_root)
    else:
        return key
    if progress is not None:
        await progress(None, "preparing")
    try:
        return await build_snapshot(
            entry, settings, config=config, profiles=profiles, revision=revision,
            root=root, work=work, snapshots_root=snapshots_root, timeout=timeout,
        )
    except SnapshotError:
        raise
    except Exception as error:
        raise SnapshotError("Windows snapshot build failed.") from error


def cleanup_work(work=Path("/work")):
    work = Path(work)
    if not work.is_dir():
        return
    for child in work.iterdir():
        if child.is_symlink() or not child.is_dir():
            child.unlink(missing_ok=True)
        else:
            shutil.rmtree(child)
