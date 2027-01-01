"""Prepare per-job local QEMU resources for managed Windows CAPE analysis."""

from contextlib import suppress
import copy
from ipaddress import IPv4Network
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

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
                 config=CONFIG):
    job_dir = Path(job_dir)
    seed = Path(seed)
    _validate_image(image)
    secure_boot = bool(image.get("secure_boot"))
    resolution = _setting(settings, "resolution")
    try:
        width, height = resolution.split("x")
    except (AttributeError, ValueError) as error:
        raise ValueError("Invalid Windows guest resolution.") from error
    machine = "q35,accel=kvm,smm=on" if secure_boot else "q35,accel=kvm"
    command = [
        "qemu-system-x86_64", "-no-user-config", "-nodefaults", "-no-reboot",
        "-machine", machine, "-cpu", "host",
        "-m", str(_setting(settings, "memory_mib")), "-smp", str(_setting(settings, "vcpus")),
        "-sandbox", SANDBOX,
        "-display", "none", "-vnc", f"unix:{job_dir}/display",
        "-device", f"VGA,xres={width},yres={height}",
        "-drive", f"file={job_dir}/overlay.qcow2,if=virtio,format=qcow2",
    ]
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
            "-object", f"filter-dump,id=pcap,netdev=web,file={job_dir}/dump.pcap",
        ])
    command.extend(["-drive", f"file={seed},media=cdrom,readonly=on"])
    return command


def _remove(path):
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)


def prepare_job(name, sample, entry, verifier, *, work=Path("/work"), config=CONFIG, profiles=PROFILES,
                root=None, revision=None):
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

    job_dir = work / "windows-guest"
    _remove(job_dir)
    job_dir.mkdir()
    input_file = work / "input" / name
    try:
        input_dir = work / "input"
        input_dir.mkdir(parents=True, exist_ok=True)
        input_file.write_bytes(sample)
        base = root / Path(image["path"]).name
        subprocess.run(
            ["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", str(base),
             str(job_dir / "overlay.qcow2")],
            check=True,
        )
        ovmf_vars = swtpm_socket = None
        if image["firmware"] == "uefi":
            ovmf_vars = job_dir / "OVMF_VARS.fd"
            template = OVMF_VARS_SECBOOT if image.get("secure_boot") else OVMF_VARS
            shutil.copyfile(template, ovmf_vars)
            os.chmod(ovmf_vars, 0o600)
        if image.get("tpm"):
            swtpm_socket = job_dir / "swtpm.sock"
        seed = make_seed(job_dir, seed_payload(entry, settings, config))
        command = qemu_command(job_dir, profile, settings, image, seed,
                               ovmf_vars=ovmf_vars, swtpm_socket=swtpm_socket, config=config)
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


def cleanup_work(work=Path("/work")):
    work = Path(work)
    if not work.is_dir():
        return
    for child in work.iterdir():
        if child.is_symlink() or not child.is_dir():
            child.unlink(missing_ok=True)
        else:
            shutil.rmtree(child)
