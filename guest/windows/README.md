# Windows guest image recipe

This directory holds the offline preparation recipe and boot bootstrap for the
local QEMU Windows images used by managed CAPE analysis. The images are rebuilt
on the sandbox host from an offline input bundle staged at
`/var/lib/c4-sandbox/windows-media/` (or on an isolated workstation with the
same media); nothing in this recipe downloads Windows components or fetches
updates.

## Committed build assets

The working automated build recipe is committed under `guest/windows/build/`:

- `build/inputs.json` describes the required offline input filenames, both
  image variants (`server-2025` with kind `server` and `client-11` with kind
  `client`), and the pinned CAPE revision `dadfb44166a7e0b5019dc5df0172a3a517996907`.
- `build/build.py` is the unattended sandbox-host image build runner; the
  Backbone setup runs it on the sandbox host for a fresh deployment.
- `build/autounattend_server.xml` and `build/autounattend_win11.xml` are the
  unattended installation answer files for Windows Server 2025 and Windows 11.
- `build/C4PREP/` is the guest payload installed during preparation (the
  `setup*.ps1` steps, driver repair scripts, `requirements.txt`, helper
  commands and a byte-identical copy of `c4-agent.ps1`).
- `build/scripts/` contains the QEMU boot, seed and offline registry helpers
  used to build, repair, resume and test both images.

The offline input bundle under `/var/lib/c4-sandbox/windows-media/` contains
the Windows Server 2025 ISO, Windows 11 ISO, `virtio-win.iso`, Python 3.11 x64
installer, Python wheels, and the pinned CAPE revision components
(`agent/` and `analyzer/windows/`). See `build/README.md` for the payload
layout and sandbox-host rebuild flow. Keep `build/C4PREP/c4-agent.ps1` in sync
with `c4-agent.ps1` in this directory; never commit installation media,
binaries, wheels, keys, credentials or generated images.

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
public per-job configuration in the catalog's `cape.managed.windows.license`
block and is carried in the read-only `C4SEED` CD volume as `c4.json`;
`c4-agent.ps1` reads that seed at boot and applies it only for that job. Do not
join a domain, bake credentials for a C4 service, preinstall samples, or
configure a controller address, result server, KMS host or DNS server in the
image.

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

The steps below describe what the committed `build/` recipe automates; follow
them manually only when repairing or adapting the recipe.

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
   the fixed-MAC control/web adapters, installs the inbound Windows Firewall
   rule allowing TCP 8000 to the CAPE agent, applies the public `license` block
   from `cape.managed.windows.license` (`/ipk` for `key`, `/skms` for `kms`,
   and `/ato` only when `activate` is true) with bounded 30-second timeouts
   and local-only generic failure logging, and starts the CAPE agent. Each
   licensing step is non-fatal: a failure, missing KMS route or timeout does
   not block the agent or analysis. License keys, command arguments and
   command output are never written to logs, reports or live channels. The
   block is public site configuration, not a secret, and must not be stored
   in the base image.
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
in a root-owned directory with mode `0711` (traversable but not writable by
the worker UID), then copy the SHA-256 values into the catalog's
`cape.managed.windows.images.*.sha256` fields and generate the verified
manifest. The staged host filename must exactly equal the basename of the
catalog `path` entry: the example catalog uses `windows-server-2025-cape.qcow2`
and `windows-11-cape.qcow2`; the Backbone site catalog uses `server-2025.qcow2`
and `client-11.qcow2`. Rename the files if your catalog paths differ. Run the
verification with `sudo` because the directory is root-owned `0711` and the
command writes the root-owned `0444` manifest:

```sh
sudo env C4_ENVIRONMENTS_FILE=environments.json PYTHONPATH=src \
  python3 -m environments --verify-images /var/lib/c4-sandbox/windows
```

The verifier rejects a symlinked or group/world-writable directory, a missing
or writable image file, or a hash mismatch, and writes a root-owned `0444`
`.verified.json` manifest in the directory with the catalog revision and each
image's name, size and SHA-256. The worker checks this manifest, file type,
permissions and size at startup without rehashing the images; a missing,
stale or mismatched manifest blocks worker startup until `configure` reruns
the verification. Re-run the command whenever an image, its catalog hash or
the catalog revision changes, and keep the images root-owned so the worker
cannot modify them.

The `cape-managed` worker image includes `ovmf`, `swtpm`, `qemu-utils` and
`genisoimage`; its OVMF paths are the Debian 4M layout under
`/usr/share/OVMF/OVMF_CODE_4M.fd`, `OVMF_CODE_4M.secboot.fd`,
`OVMF_VARS_4M.fd` and `OVMF_VARS_4M.ms.fd`.

## Runtime sizing, cleanup and removal

Each job boots the read-only base with a sparse per-job overlay sized from the
image's catalog `disk_gib` (64 GiB for Server 2025, 80 GiB for Windows 11 in
the example), plus OVMF variables and swtpm TPM state for TPM images, in the
host `cape-work` directory mounted at `/work` (created by Ansible at
`/var/lib/c4-sandbox/cape-work`). The worker refuses a job unless
`disk_gib + 8 GiB` is free on `/work`. Budget host disk for both compressed
base images under `/var/lib/c4-sandbox/windows/` (or the configured
`sandbox_dir`), Docker layers, and at least one overlay; the reference
deployment uses a 250 GiB root volume.
A Windows-capable catalog must keep one CAPE worker at 4 vCPUs and 12,288 MiB
memory in the example so the largest 8 GiB guest plus overhead fits.

The worker copies a completed web-run PCAP into the host-retained `pcaps`
directory, removes the overlay, OVMF variables, swtpm state, seed, sample,
database, logs, reports and job-local pcap after each Windows job, and clears
stale `/work` at startup. A worker killed hard can leave state until the replacement
worker starts. `docker compose down` leaves the host `cape-work` directory in
place; clear stale contents under `/var/lib/c4-sandbox/cape-work` while stopped
when tearing down. To
disable Windows analysis, drain CAPE jobs, remove the Windows environments and
`cape.managed.windows` block from the catalog, reconfigure the stack, and
delete the staged images and `.verified.json` if they are no longer needed.

## Snapshot cache

Managed Windows jobs lazily build an immutable VM-state snapshot on the first
run for a key and restore it on later runs instead of cold-booting. Compose
mounts the host `cape-vms` directory at `/vms` for the `cape` worker only
(Backbone uses `/var/lib/c4-sandbox/cape-vms`). The host directory must be
owned by UID/GID 10001 with mode `0700`; committed snapshots are read-only
`0500` directories with `0400` files containing `disk.qcow2`, `state.bin`,
`ovmf_vars.fd` when UEFI, `tpm/` when TPM is enabled and `manifest.json`.
Snapshot state contains guest disk/RAM data and applied public licensing
configuration, so keep it private; the guest never sees `/vms`, and base
images remain root-owned read-only under `/var/lib/c4-sandbox/windows/`.

Before the task is submitted the job reports `preparing` and the broker extends
its deadline for the one-time build; the build is bounded by the profile
`boot_timeout`. Snapshots are keyed by catalog revision, image entry, host
CPU/kernel/KVM, QEMU/OVMF/swtpm versions, seed digest and hardware/network
settings, so rebuilding or restaging an image invalidates old snapshots. If
`/vms` is missing, not a worker-owned `0700` directory, unwritable (including
a read-only mount) or below `memory_mib + 8 GiB` free space, the job logs a
generic fallback line and uses the cold boot for that run. Build errors fail
before submission; restore errors and mismatched snapshot inputs invalidate
that key and let the next run rebuild.

`TPM_SNAPSHOTS_ENABLED = False` is the default in `src/cape_snapshots.py`
until live Windows 11 TPM/Secure Boot restore validation passes, so Windows 11
uses cold boot while Server 2025 snapshots continue. Flip it to `True` only
after that validation proves deterministic cross-process TPM restore. Worker startup removes orphan `/vms/.build-*` staging directories
and keeps committed keys. Use `src/cape_snapshots.py list`, `verify --hashes`,
`remove <key>` and `prune` for maintenance. On teardown remove
`/var/lib/c4-sandbox/cape-vms` contents (or standalone `cape-vms/`) while
stopped; otherwise snapshots persist and consume disk. Budget for both images,
`/work` overlays and snapshot growth, and rebuild images with the committed
recipe and sandbox-host rebuild flow in `build/README.md` from the offline
media bundle at `/var/lib/c4-sandbox/windows-media/` when staging a fresh host.
