# Windows guest build assets

This directory holds the working unattended-installation and preparation
recipe used to rebuild the two managed CAPE Windows images from an offline
input bundle on the sandbox host. Only scripts and configuration belong here;
never commit installation media, binaries, wheels, keys, credentials,
screenshots or generated images.

`inputs.json` is the machine-readable description of the offline input bundle:
the pinned CAPE revision, each image variant (`server-2025` with kind `server`
and `client-11` with kind `client`), its unattended answer file, and the input
filenames expected under `/var/lib/c4-sandbox/windows-media/`.

## Offline input bundle

Stage these licensed, offline inputs on the sandbox host under
`/var/lib/c4-sandbox/windows-media/`:

- `windows-server-2025.iso` — Windows Server 2025 Desktop Experience
  installation media (image index 2, no product key).
- `windows-11.iso` — Windows 11 Pro, Enterprise or Edu installation media
  (image index 1, no product key).
- `virtio-win.iso` — virtio-win driver ISO providing `viostor`, `vioscsi`,
  `NetKVM`, `vioserial`, `Balloon` and `viosock` for `2k25\amd64` and
  `w11\amd64`.
- `python-installer.exe` — Python 3.11 (64-bit) offline installer, copied into
  the `C4PREP` payload directory.
- Python wheels for `requirements.txt` (`pywin32`, `requests` and their
  dependencies) in the payload `wheels/` directory. The filenames pinned in
  `inputs.json` are the tested versions.
- CAPE revision `dadfb44166a7e0b5019dc5df0172a3a517996907` components from
  `https://github.com/kevoreilly/CAPEv2`: `agent/` and `analyzer/windows/`,
  copied into the payload as `cape/agent/` and `cape/analyzer/windows/`.

The build flow combines these inputs with the committed `C4PREP/` payload into
a `C4PREP` datasource CD, attaches it together with the OS ISO and virtio ISO,
and boots the preparation VM. Keys, addresses, licenses and samples are not
part of the bundle; they are supplied per job through the read-only `C4SEED`
volume as described in `../README.md`.

## Layout

- `autounattend_server.xml`, `autounattend_win11.xml` — unattended
  installation answer files for the Server 2025 and Windows 11 images. They
  create `C4Analyst`, enable auto-logon with the fixed lab password
  `C4Sandbox2026`, and run `C4PREP\setup.ps1` at first logon.
- `C4PREP/setup.ps1`, `setup2.ps1`, `setup3.ps1` — guest preparation steps:
  disable updates and Defender interference, install Python 3.11 and the
  offline wheels, copy the CAPE agent/analyzer and `c4-agent.ps1` into
  `C:\cape`, install the virtio drivers, configure auto-logon, register the
  `C4Agent` scheduled task, and shut down.
- `C4PREP/fixdrivers.ps1`, `fixvirtio.ps1` — driver-repair passes for a guest
  booted with a virtio system disk.
- `C4PREP/c4-agent.ps1` — byte-identical copy of `../c4-agent.ps1`; update both
  together.
- `C4PREP/requirements.txt` — Python packages installed offline from the wheel
  directory.
- `C4PREP/C4Finish.cmd`, `C4Fix.cmd`, `resume.cmd`, `runonce.reg` — guest-side
  helpers used to resume or repair a build.
- `scripts/mkseed.sh` — creates test `C4SEED` ISOs for the fixed-MAC adapters.
- `scripts/set_runonce.sh`, `scripts/edit_hive.sh` — inject `RunOnce` repair
  commands into an offline guest registry hive with `qemu-nbd` and `hivexsh`.
- `scripts/run_server_build.sh`, `scripts/run_win11_build.sh` — boot a VM to
  install from the OS ISO plus payload and virtio media.
- `scripts/run_server_fix.sh`, `scripts/run_win11_fix.sh` — boot with the virtio
  media to repair drivers.
- `scripts/run_server.sh`, `scripts/run_win11.sh` — initial installation boot
  with only the OS, payload and attestation media.
- `scripts/run_server_resume.sh`, `scripts/run_resume_win11.sh` — boot a
  prepared guest with the payload CD to continue setup.
- `scripts/run_server_test.sh`, `scripts/run_win11_test.sh` — boot the final
  image with a virtio system disk and a test seed to verify the boot bootstrap
  and fixed-MAC networking.

## Rebuild flow

On the sandbox host, stage the offline input bundle at
`/var/lib/c4-sandbox/windows-media/`, build the `C4PREP` payload and seed
media from the committed `C4PREP/` files in this directory, run the matching
`scripts/run_*` workflow, verify the guest with the test seed, then convert
the resulting qcow2 images and stage them read-only under
`/var/lib/c4-sandbox/windows/` as described in `../README.md`. The preparation
VM uses the same q35 machine, fixed MAC addresses, virtio devices, and, for
Windows 11, OVMF Secure Boot and TPM 2.0 settings as analysis time.

`build.py` bounds each image build with staged command timeouts: 90 minutes
for the unattended install/preparation phase, 45 minutes for qcow2 conversion
and 15 minutes for `qemu-img check`. Two sequential images therefore fit
within a 6-hour (360-minute) CI job budget with room for setup and validation.
A fresh setup runs both builds; routine reconfiguration reuses installed
images when `windows/built.json` and the catalog basenames match.
