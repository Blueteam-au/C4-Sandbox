# Windows guest image recipe

This directory holds the offline preparation recipe and boot bootstrap for the
local QEMU Windows images used by managed CAPE analysis. The images are built on
an isolated workstation from licensed installation media; nothing in this
recipe downloads Windows components or fetches updates.

## Images

Prepare two base images with the same conventions:

- **Windows Server 2025** — Desktop Experience edition, matching the
  `server-2025` catalog image (`kind: server`).
- **Windows 11** — Pro, Enterprise or Edu edition, matching the `client-11`
  catalog image (`kind: client`). Windows 11 requires **UEFI**, **Secure Boot**
  and **TPM 2.0**; create and boot the guest with OVMF Secure Boot firmware
  (`OVMF_CODE_4M.secboot.fd` / `OVMF_VARS_4M.ms.fd`) and a `swtpm` TPM 2.0
  device. Server 2025 may use UEFI or BIOS, but Secure Boot/TPM must match the
  catalog flags.

The base image ships with no baked configuration: no addresses, no keys, no
activation key, and no sample files. Install from offline licensed media with
no product key entered and leave Windows **unactivated**. Product licensing is
public per-job configuration in the catalog's `windows.license` block and is
carried in the read-only `C4SEED` CD volume as `c4.json`; `c4-agent.ps1` reads
that seed at boot and applies it only for that job. Do not join a domain, bake
credentials for a C4 service, preinstall samples, or configure a controller
address, result server, KMS host or DNS server in the image.

## Virtual hardware

Create the preparation VM with the same devices used at analysis time:

- q35 machine with KVM, virtio disk (`if=virtio`) and two virtio-net-pci NICs.
- **Fixed MAC addresses**: the control adapter is `52:54:00:12:34:56` and the
  optional web adapter is `52:54:00:12:34:57`. The bootstrap matches adapters
  by these MACs, so never change them in the image or the QEMU command.
- Attach the **virtio** driver ISO (`virtio-win`) offline and install
  `viostor`, `vioscsi`, `NetKVM`, `vioserial`, `Balloon` and `viosock` drivers
  during setup (or inject them with DISM into `install.wim`). Windows Setup
  needs `viostor` to see the virtio system disk and `NetKVM` for the adapters.
- For Windows 11, attach an OVMF Secure Boot vars image and a swtpm socket with
  TPM 2.0 before first boot, and confirm `msinfo32` reports UEFI, Secure Boot
  enabled and TPM 2.0 present.
- Do not attach a network bridge or NAT during preparation; install from local
  ISO/WSUS media only.

## Offline OS preparation

1. Install Windows unattended from the offline ISO into the q35 UEFI/BIOS VM.
   Do not enter a product key and do not enable internet activation.
2. In Windows Setup / audit mode install the virtio drivers from the offline
   virtio ISO. Remove any temporary driver ISO and installation media afterward.
3. Create the local administrator account `C4Analyst` and configure
   **auto-logon** for it (for example with the unattend
   `AutoLogon` settings or `reg add` of `AutoAdminLogon`). The interactive
   analyst desktop must be ready at boot for CAPE samples. Do not store a
   domain credential.
4. Disable Windows Update, Defender sample submission, cloud content and
   first-run privacy/OneDrive prompts; set a fixed wall clock timezone only if
   required by the catalog profile, never a baked host address.
5. Install Python 3.11 (64-bit) offline to `C:\Python311` and add it to the
   machine `PATH` so `C:\Python311\pythonw.exe` exists.
6. Copy the pinned CAPE guest components from a checkout of
   `https://github.com/kevoreilly/CAPEv2` at revision
   `dadfb44166a7e0b5019dc5df0172a3a517996907`:

   - `agent\` → `C:\cape\agent\` (the agent is `C:\cape\agent\agent.py`).
   - `analyzer\windows\` → `C:\cape\analyzer\windows\` (the monitor/analyzer is
     `C:\cape\analyzer\windows\analyzer.py`).

   The agent listens on control port 8000. The CAPE controller launches the
   monitor per analysis through the agent with a generated `analysis.conf`,
   so keep the analyzer tree on disk but do not bake an `analysis.conf`,
   controller IP, result-server port or token into the image.
7. Copy `c4-agent.ps1` from this directory to `C:\cape\c4-agent.ps1`.
8. Register the scheduled task named **`C4Agent`** to run
   `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File
   C:\cape\c4-agent.ps1` at boot (At startup trigger) as `C4Analyst` with
   highest privileges, using the auto-logon account credentials. The task must
   not run more than once per boot. It reads `C4SEED` (`c4.json`), configures
   the fixed-MAC control/web adapters, applies the public `license` block
   (`/ipk`, `/skms`, and `/ato` only when `activate` is true) with bounded
   timeouts and local-only failure logging, and starts the CAPE agent. License
   keys and command arguments are never written to logs, reports or live
   channels.
9. Shut down cleanly, remove temporary files, log files and any sample/test
   artifacts, and confirm the image is still unactivated with no product key,
   addresses, keys or samples baked in. Generalize with `sysprep /generalize
   /oobe /shutdown` only if your offline workflow preserves the auto-logon
   analyst account and `C4Agent` task; otherwise leave the prepared image as
   the template.

## Conversion and staging

Convert the prepared qcow2 (or raw) image to a compressed qcow2, compute its
SHA-256, and stage it read-only as root:

```sh
qemu-img convert -O qcow2 -c windows-server-2025.qcow2 windows-server-2025-cape.qcow2
qemu-img convert -O qcow2 -c windows-11.qcow2 windows-11-cape.qcow2

sha256sum windows-server-2025-cape.qcow2 windows-11-cape.qcow2

sudo install -d -o root -g root -m 0711 /var/lib/c4-sandbox/windows
sudo install -o root -g root -m 0444 windows-server-2025-cape.qcow2 \
  /var/lib/c4-sandbox/windows/windows-server-2025-cape.qcow2
sudo install -o root -g root -m 0444 windows-11-cape.qcow2 \
  /var/lib/c4-sandbox/windows/windows-11-cape.qcow2
```

Place each staged image at
`/var/lib/c4-sandbox/windows/<name>.qcow2` with mode `0444`, owned by `root`,
in a non-world-writable directory, then copy the SHA-256 values into the
catalog's `cape.managed.windows.images.*.sha256` fields and generate the
verified manifest with:

```sh
C4_ENVIRONMENTS_FILE=environments.json PYTHONPATH=src \
  python3 -m environments --verify-images /var/lib/c4-sandbox/windows
```

The `cape-managed` worker image includes `ovmf`, `swtpm`, `qemu-utils` and
`genisoimage`; its OVMF paths are the Debian 4M layout under
`/usr/share/OVMF/OVMF_CODE_4M.fd`, `OVMF_CODE_4M.secboot.fd`,
`OVMF_VARS_4M.fd` and `OVMF_VARS_4M.ms.fd`.
