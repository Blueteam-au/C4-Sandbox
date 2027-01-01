"""Build the managed Windows guest images on the sandbox host.

The runner consumes an offline input bundle (licensed OS ISOs, virtio ISO,
Python installer and wheels), the committed unattended/preparation assets in
this directory, and the pinned CAPE agent/analyzer tree supplied by the
``windows-builder`` container stage. It never downloads Windows components or
attaches a bridged/NAT network to the preparation VM.
"""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time


BUILD_DIR = Path(__file__).resolve().parent
MANIFEST_PATH = BUILD_DIR / "inputs.json"

DEFAULT_OVMF_DIR = Path("/usr/share/OVMF")
DEFAULT_CAPE_DIR = Path("/opt/cape")

GIB = 1 << 30
DISK_GIB = {"server-2025": 64, "client-11": 80}
RAW_HEADROOM = 2 * GIB
OUTPUT_RESERVE = 8 * GIB
MIN_INSTALLED_BYTES = 4 * GIB

# Staged budgets fit both sequential image builds inside the 6-hour (360 min)
# GitHub Actions job limit: 2 * (90 min install + 45 min convert + 15 min check)
# = 300 min, leaving time for builder setup, validation and the rest of configure.
INSTALL_TIMEOUT = 90 * 60
CONVERT_TIMEOUT = 45 * 60
CHECK_TIMEOUT = 15 * 60
TOOL_TIMEOUT = 300
SWTPM_TIMEOUT = 30

SUCCESS_MARKER = "C4PREP_SUCCESS"
FAILURE_MARKER = "C4PREP_FAILED"

CONTROL_MAC = "52:54:00:12:34:56"
WEB_MAC = "52:54:00:12:34:57"

REQUIRED_SCALARS = (
    ("windows_server_2025_iso", "windows_server_2025_iso"),
    ("windows_11_iso", "windows_11_iso"),
    ("virtio_iso", "virtio_iso"),
    ("python_installer", "python_installer"),
)


class BuildError(RuntimeError):
    """Raised when the image build orchestration fails."""


def load_manifest(path=None):
    manifest_path = Path(path) if path is not None else MANIFEST_PATH
    return json.loads(manifest_path.read_text(encoding="utf-8"))


def _normalise_hashes(value):
    hashes = {}
    if isinstance(value, dict):
        sha_map = value.get("sha256")
        if isinstance(sha_map, dict):
            hashes.update(_normalise_hashes(sha_map))
        files = value.get("files")
        if isinstance(files, (dict, list)):
            hashes.update(_normalise_hashes(files))
            return hashes
        for name, entry in value.items():
            if not isinstance(name, str):
                continue
            if isinstance(entry, str):
                hashes[Path(name).name] = entry.lower()
            elif isinstance(entry, dict):
                digest = entry.get("sha256") or entry.get("sha")
                if isinstance(digest, str):
                    hashes[Path(name).name] = digest.lower()
    elif isinstance(value, list):
        for entry in value:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name") or entry.get("file") or entry.get("filename") or entry.get("path")
            digest = entry.get("sha256") or entry.get("sha")
            if isinstance(name, str) and isinstance(digest, str):
                hashes[Path(name).name] = digest.lower()
    return hashes


def _listed_hashes(media, manifest):
    hashes = {}
    for source in (manifest, manifest.get("offline_inputs", {})):
        if not isinstance(source, dict):
            continue
        for key in ("sha256", "hashes"):
            if key in source:
                hashes.update(_normalise_hashes(source[key]))
    media_json = media / "media.json"
    if media_json.is_file():
        try:
            data = json.loads(media_json.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"invalid {media_json}: {exc}") from exc
        hashes.update(_normalise_hashes(data))
    return hashes


def validate_media(media: Path, manifest: dict) -> dict:
    """Validate the offline input bundle and return logical name -> path."""

    media = Path(media)
    if not media.is_dir():
        raise ValueError(f"media directory does not exist: {media}")
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a mapping")
    offline = manifest.get("offline_inputs")
    if not isinstance(offline, dict):
        raise ValueError("manifest is missing offline_inputs")

    required = {}
    for logical, key in REQUIRED_SCALARS:
        filename = offline.get(key)
        if not isinstance(filename, str) or not filename:
            raise ValueError(f"manifest offline_inputs.{key} is missing")
        required[logical] = filename
    wheels = offline.get("wheels")
    if not isinstance(wheels, list) or not wheels:
        raise ValueError("manifest offline_inputs.wheels is missing")
    for wheel in wheels:
        if not isinstance(wheel, str) or not wheel:
            raise ValueError("manifest offline_inputs.wheels contains an invalid name")
        required[f"wheels/{wheel}"] = wheel

    hashes = _listed_hashes(media, manifest)
    resolved = {}
    for logical, filename in required.items():
        path = media / filename
        if not path.is_file():
            raise ValueError(f"missing required offline input: {path}")
        expected = hashes.get(Path(filename).name)
        if expected is None:
            raise ValueError(f"missing sha256 entry for offline input: {filename}")
        if len(expected) != 64 or any(c not in "0123456789abcdef" for c in expected):
            raise ValueError(f"invalid sha256 entry for offline input: {filename}")
        actual = _sha256_file(path)
        if actual != expected:
            raise ValueError(
                f"sha256 mismatch for offline input {filename}: expected {expected}, got {actual}"
            )
        resolved[logical] = path
    return resolved


def _sha256_file(path):
    digest = sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _ovmf_dir():
    return Path(os.environ.get("C4_OVMF_DIR", str(DEFAULT_OVMF_DIR)))


def _cape_dir():
    return Path(os.environ.get("C4_CAPE_DIR", str(DEFAULT_CAPE_DIR)))


def _require_space(work, output, raw_bytes):
    work_free = shutil.disk_usage(work).free
    if work_free < raw_bytes + RAW_HEADROOM:
        raise BuildError(
            f"insufficient free space in {work}: need {raw_bytes + RAW_HEADROOM} bytes, have {work_free}"
        )
    output_free = shutil.disk_usage(output).free
    if output_free < OUTPUT_RESERVE:
        raise BuildError(
            f"insufficient free space in {output}: need {OUTPUT_RESERVE} bytes, have {output_free}"
        )


def _kill_process(process):
    if isinstance(process, subprocess.Popen):
        if process.poll() is None:
            try:
                process.kill()
                process.wait(timeout=30)
            except (OSError, subprocess.TimeoutExpired):
                pass
        return
    kill = getattr(process, "kill", None)
    if callable(kill):
        try:
            kill()
        except OSError:
            pass


def _kill_processes(processes):
    for process in reversed(processes):
        _kill_process(process)


def _execute(run, cmd, *, timeout, processes):
    """Run one command, recording any process so finally can terminate it."""

    if run is subprocess.run:
        try:
            process = subprocess.Popen(cmd)
        except OSError as exc:
            raise BuildError(f"failed to start {cmd[0]}: {exc}") from exc
        processes.append(process)
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            _kill_process(process)
            raise BuildError(f"command timed out after {timeout}s: {' '.join(cmd)}") from exc
        if process.returncode != 0:
            raise BuildError(
                f"command exited with {process.returncode}: {' '.join(cmd)}"
            )
        return process

    try:
        result = run(cmd, check=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise BuildError(f"command timed out after {timeout}s: {' '.join(cmd)}") from exc
    except (subprocess.CalledProcessError, OSError) as exc:
        raise BuildError(f"command failed: {' '.join(cmd)}: {exc}") from exc
    if result is not None and callable(getattr(result, "kill", None)):
        processes.append(result)
    return result


def _stop_pidfile(pidfile):
    pidfile = Path(pidfile)
    if not pidfile.is_file():
        return False
    try:
        pid = int(pidfile.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return False
    try:
        os.kill(pid, 15)
    except OSError:
        return False
    return True


def _genisoimage(run, iso, source, volid, processes):
    cmd = [
        "genisoimage", "-quiet", "-output", str(iso),
        "-volid", volid, "-joliet", "-rock", str(source),
    ]
    _execute(run, cmd, timeout=TOOL_TIMEOUT, processes=processes)


def _serial_tail(serial_log, limit=300):
    try:
        text = Path(serial_log).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    text = text.replace("\x1b", "").replace("\x00", " ").replace("\r", " ")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return (" | ".join(lines[-3:]))[-limit:]


def _progress_watcher(name, raw, serial_log, stop):
    started = time.monotonic()
    while not stop.wait(60):
        try:
            allocated = raw.stat().st_blocks * 512 // (1024 * 1024)
        except OSError:
            allocated = -1
        elapsed = int(time.monotonic() - started)
        print(
            "windows build progress: "
            f"image={name} phase=install elapsed={elapsed}s "
            f"disk_allocated_mib={allocated} serial_tail={_serial_tail(serial_log)!r}",
            flush=True,
        )


def _press_boot_key(monitor, raw, timeout=120.0):
    """Answer the Windows ISO prompts until the guest starts writing its disk."""

    deadline = time.monotonic() + timeout
    while not Path(monitor).exists() and time.monotonic() < deadline:
        time.sleep(0.2)
    sock = None
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(2)
        while time.monotonic() < deadline:
            try:
                sock.connect(str(monitor))
                break
            except OSError:
                time.sleep(0.2)
        else:
            return
        print("windows build boot-keys: monitor connected", flush=True)
        time.sleep(2.0)
        sock.sendall(b"system_reset\n")
        time.sleep(1.0)
        reason = "timeout"
        while time.monotonic() < deadline:
            try:
                if raw.stat().st_blocks * 512 > 64 * 1024 * 1024:
                    reason = "disk-write-started"
                    break
            except OSError:
                pass
            try:
                sock.sendall(b"sendkey spc\n")
                time.sleep(0.15)
                sock.sendall(b"sendkey ret\n")
            except OSError:
                reason = "socket-closed"
                break
            time.sleep(0.15)
        print(f"windows build boot-keys: stopped ({reason})", flush=True)
    except OSError as error:
        print(f"windows build boot-keys: error {error}", flush=True)
    finally:
        if sock is not None:
            sock.close()


def _qemu_command(
    name, phase, variant, *, raw, code, vars_path, tpm_sock, trigger, drives, serial_log,
    monitor=None,
):
    secure = bool(variant.get("secure_boot"))
    machine = "q35,accel=kvm,smm=on" if secure else "q35,accel=kvm"
    cmd = [
        "qemu-system-x86_64",
        "-name", f"{name}-{phase}",
        "-enable-kvm",
        "-machine", machine,
        "-cpu", "host",
        "-smp", "4",
        "-m", "4096",
    ]
    if secure:
        cmd += ["-global", "driver=cfi.pflash01,property=secure,value=on"]
    cmd += [
        "-drive", f"if=pflash,format=raw,readonly=on,file={code}",
        "-drive", f"if=pflash,format=raw,file={vars_path}",
    ]
    if variant.get("tpm"):
        cmd += [
            "-chardev", f"socket,id=chrtpm,path={tpm_sock}",
            "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
            "-device", "tpm-crb,tpmdev=tpm0",
        ]
    cmd += [
        "-drive", f"file={raw},if=ide,format=raw",
    ]
    for drive in drives:
        cmd += ["-drive", f"file={drive},media=cdrom,readonly=on"]
    cmd += [
        "-drive", f"file={trigger},if=virtio,format=qcow2",
        "-netdev", "user,id=n0,restrict=on",
        "-device", f"virtio-net-pci,netdev=n0,mac={CONTROL_MAC}",
        "-netdev", "user,id=n1,restrict=on",
        "-device", f"virtio-net-pci,netdev=n1,mac={WEB_MAC}",
        "-device", "qemu-xhci,id=xhci",
        "-device", "usb-tablet,bus=xhci.0",
        "-vga", "std",
        "-display", "none",
        "-serial", f"file:{serial_log}",
    ]
    if monitor is not None:
        cmd += ["-monitor", f"unix:{monitor},server,nowait"]
    return cmd


def _stage_payload(staging, paths):
    payload = staging / "payload"
    c4prep = payload / "C4PREP"
    shutil.copytree(BUILD_DIR / "C4PREP", c4prep)
    shutil.copy2(paths["python_installer"], c4prep / "python-installer.exe")
    wheels_dir = c4prep / "wheels"
    wheels_dir.mkdir()
    for key, path in paths.items():
        if key.startswith("wheels/"):
            shutil.copy2(path, wheels_dir / path.name)

    cape_root = _cape_dir()
    agent_dir = cape_root / "agent"
    analyzer_dir = cape_root / "analyzer" / "windows"
    if not (agent_dir / "agent.py").is_file() or not (analyzer_dir / "analyzer.py").is_file():
        raise BuildError(
            f"pinned CAPE agent/analyzer tree is missing under {cape_root}; "
            "it is supplied by the windows-builder stage from cape-build"
        )
    cape_target = c4prep / "cape"
    shutil.copytree(agent_dir, cape_target / "agent")
    shutil.copytree(analyzer_dir, cape_target / "analyzer" / "windows")

    return payload, staging / "payload.iso"


def _verify_completion(serial_log):
    serial_log = Path(serial_log)
    if not serial_log.is_file():
        raise BuildError(
            f"guest completion marker is missing (no serial log at {serial_log})"
        )
    lines = [
        line.strip()
        for line in serial_log.read_text(encoding="utf-8", errors="replace").splitlines()
    ]
    failures = [line for line in lines if line.startswith(FAILURE_MARKER)]
    if failures:
        raise BuildError(f"guest preparation failed: {failures[0]}")
    if SUCCESS_MARKER not in lines:
        raise BuildError(
            f"guest completion marker {SUCCESS_MARKER!r} was not reported on the serial log"
        )


def _verify_installed_disk(raw):
    if not raw.is_file():
        raise BuildError(f"raw install disk is missing: {raw}")
    stat_result = raw.stat()
    if stat_result.st_size <= 0:
        raise BuildError(f"raw install disk is empty: {raw}")
    allocated = getattr(stat_result, "st_blocks", 0) * 512
    if allocated < MIN_INSTALLED_BYTES:
        raise BuildError(
            f"raw install disk has insufficient allocated data for a completed "
            f"preparation: {allocated} bytes < {MIN_INSTALLED_BYTES}"
        )


def build_image(
    name: str, media: Path, output: Path, *, work: Path, run=subprocess.run, manifest=None
):
    """Build one Windows image and return its name, path, sha256 and size."""

    if manifest is None:
        manifest = load_manifest()
    images = manifest.get("images", {})
    if name not in images:
        raise ValueError(f"unknown image variant: {name}")
    variant = images[name]
    media = Path(media)
    output = Path(output)
    work = Path(work)
    paths = validate_media(media, manifest)

    output.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)
    disk_gib = int(variant.get("disk_gib", DISK_GIB.get(name, 64)))
    raw_bytes = disk_gib * GIB
    _require_space(work, output, raw_bytes)

    secure = bool(variant.get("secure_boot"))
    ovmf_dir = _ovmf_dir()
    code = ovmf_dir / ("OVMF_CODE_4M.secboot.fd" if secure else "OVMF_CODE_4M.fd")
    template = ovmf_dir / ("OVMF_VARS_4M.ms.fd" if secure else "OVMF_VARS_4M.fd")
    if not code.is_file() or not template.is_file():
        raise BuildError(f"OVMF firmware files are missing under {ovmf_dir}")

    staged = Path(tempfile.mkdtemp(prefix=f"{name}-", dir=work))
    processes = []
    temp_output = output / f".{name}.qcow2.tmp"
    try:
        print(f"windows build progress: image={name} phase=prepare", flush=True)
        # Stage the unattended answer file and the offline C4PREP payload.
        unattend_src = BUILD_DIR / variant["unattend"]
        if not unattend_src.is_file():
            raise BuildError(f"missing unattended answer file: {unattend_src}")
        unattend_dir = staged / "unattend"
        unattend_dir.mkdir()
        shutil.copy2(unattend_src, unattend_dir / "autounattend.xml")
        unattend_iso = staged / "unattend.iso"
        _genisoimage(run, unattend_iso, unattend_dir, "C4UNATTEND", processes)

        payload_dir, payload_iso = _stage_payload(staged, paths)
        _genisoimage(run, payload_iso, payload_dir, "C4PREP", processes)

        vars_path = staged / template.name
        shutil.copy2(template, vars_path)

        os_key = "windows_server_2025_iso" if variant.get("kind") == "server" else "windows_11_iso"
        os_iso = paths[os_key]
        virtio_iso = paths["virtio_iso"]

        raw = staged / f"{name}.raw"
        trigger = staged / "virtio-trigger.qcow2"
        _execute(
            run,
            ["qemu-img", "create", "-f", "raw", str(raw), f"{disk_gib}G"],
            timeout=TOOL_TIMEOUT,
            processes=processes,
        )
        _execute(
            run,
            ["qemu-img", "create", "-f", "qcow2", str(trigger), "1G"],
            timeout=TOOL_TIMEOUT,
            processes=processes,
        )

        # setup.ps1 installs virtio drivers (boot-start viostor/vioscsi),
        # prepares the agent and shuts the guest down. Guest reboots during
        # specialize/OOBE must be allowed, so QEMU uses default reboot behavior
        # and only exits on the scripted shutdown. On failure setup.ps1 leaves
        # the guest running so this bounded wait times out instead of
        # publishing a partial image.
        phase = "install"
        drives = (os_iso, unattend_iso, payload_iso, virtio_iso)
        tpm_sock = staged / "swtpm.sock"
        pidfile = staged / "swtpm.pid"
        serial_log = staged / "serial.log"
        tpm_started = False
        if variant.get("tpm"):
            tpm_state = staged / "tpm"
            tpm_state.mkdir(exist_ok=True)
            _execute(
                run,
                [
                    "swtpm", "socket",
                    "--tpmstate", f"dir={tpm_state}",
                    "--tpm2",
                    "--ctrl", f"type=unixio,path={tpm_sock}",
                    "--daemon",
                    "--pid", f"file={pidfile}",
                ],
                timeout=SWTPM_TIMEOUT,
                processes=processes,
            )
            tpm_started = True
        try:
            monitor = staged / "monitor.sock"
            cmd = _qemu_command(
                name, phase, variant,
                raw=raw, code=code, vars_path=vars_path,
                tpm_sock=tpm_sock, trigger=trigger, drives=drives,
                serial_log=serial_log, monitor=monitor,
            )
            print(
                f"windows build progress: image={name} phase=install starting QEMU",
                flush=True,
            )
            stop_progress = threading.Event()
            progress_thread = None
            if run is subprocess.run:
                threading.Thread(
                    target=_press_boot_key, args=(monitor, raw), daemon=True
                ).start()
                progress_thread = threading.Thread(
                    target=_progress_watcher,
                    args=(name, raw, serial_log, stop_progress),
                    daemon=True,
                )
                progress_thread.start()
            try:
                _execute(run, cmd, timeout=INSTALL_TIMEOUT, processes=processes)
            finally:
                stop_progress.set()
            print(
                "windows build progress: "
                f"image={name} phase=install QEMU exited",
                flush=True,
            )
        finally:
            if tpm_started:
                _stop_pidfile(pidfile)
                for leftover in (pidfile, tpm_sock):
                    try:
                        leftover.unlink()
                    except FileNotFoundError:
                        pass

        print(f"windows build progress: image={name} phase=verify", flush=True)
        _verify_completion(serial_log)
        _verify_installed_disk(raw)
        print(f"windows build progress: image={name} phase=convert", flush=True)
        _execute(
            run,
            ["qemu-img", "convert", "-O", "qcow2", "-c", str(raw), str(temp_output)],
            timeout=CONVERT_TIMEOUT,
            processes=processes,
        )
        if not temp_output.is_file() or temp_output.stat().st_size <= 0:
            raise BuildError(f"compressed image was not produced: {temp_output}")
        print(f"windows build progress: image={name} phase=check", flush=True)
        _execute(
            run,
            ["qemu-img", "check", str(temp_output)],
            timeout=CHECK_TIMEOUT,
            processes=processes,
        )
        final_path = output / f"{name}.qcow2"
        os.replace(temp_output, final_path)
        print(f"windows build progress: image={name} phase=done", flush=True)
        return {
            "name": name,
            "path": str(final_path),
            "sha256": _sha256_file(final_path),
            "size": final_path.stat().st_size,
        }
    except Exception as error:
        print(
            f"windows build diagnostics: image={name} error={error} "
            f"serial_tail={_serial_tail(serial_log if 'serial_log' in locals() else staged / 'serial.log', 1200)!r}",
            file=sys.stderr,
            flush=True,
        )
        try:
            temp_output.unlink()
        except FileNotFoundError:
            pass
        raise
    finally:
        _kill_processes(processes)
        for pidfile in staged.glob("swtpm.pid"):
            _stop_pidfile(pidfile)
        if os.environ.get("C4_WINDOWS_KEEP_FAILURE") != "1" or not any(
            path.name in ("serial.log",) for path in staged.rglob("*")
        ):
            shutil.rmtree(staged, ignore_errors=True)


def build_all(media: Path, output: Path, *, work: Path, manifest: dict, run=subprocess.run):
    """Build every image in the manifest and write output/built.json."""

    media = Path(media)
    output = Path(output)
    work = Path(work)
    output.mkdir(parents=True, exist_ok=True)
    work.mkdir(parents=True, exist_ok=True)
    validate_media(media, manifest)
    images = manifest.get("images")
    if not isinstance(images, dict) or not images:
        raise ValueError("manifest is missing images")
    results = {}
    temp_manifest = output / "built.json.tmp"
    try:
        for name in images:
            results[name] = build_image(
                name, media, output, work=work, run=run, manifest=manifest
            )
        saved = {
            name: {"sha256": result["sha256"], "size": result["size"]}
            for name, result in results.items()
        }
        temp_manifest.write_text(json.dumps(saved, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(temp_manifest, output / "built.json")
    finally:
        try:
            temp_manifest.unlink()
        except FileNotFoundError:
            pass
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--media", required=True, help="offline input media directory")
    parser.add_argument("--output", required=True, help="output directory for qcow2 images")
    parser.add_argument("--work", required=True, help="temporary build directory")
    parser.add_argument("--manifest", default=str(MANIFEST_PATH), help="inputs manifest path")
    args = parser.parse_args(argv)
    try:
        manifest = load_manifest(args.manifest)
        results = build_all(
            Path(args.media), Path(args.output), work=Path(args.work), manifest=manifest
        )
    except (BuildError, ValueError, OSError) as exc:
        print(f"windows build failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(results, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
