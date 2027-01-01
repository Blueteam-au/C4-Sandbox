#!/bin/bash
set -e
img=$1
sudo qemu-nbd --disconnect /dev/nbd0 >/dev/null 2>&1 || true
sudo qemu-nbd -c /dev/nbd0 "$img"
sleep 1
sudo partprobe /dev/nbd0
sleep 1
sudo ntfsfix -d /dev/nbd0p3 >/dev/null 2>&1 || true
sudo mkdir -p /mnt/w
sudo mount -t ntfs3 /dev/nbd0p3 /mnt/w || sudo mount -t ntfs-3g /dev/nbd0p3 /mnt/w
echo "before:"
sudo hivexsh /mnt/w/Windows/System32/config/SOFTWARE <<'INNER'
cd \Microsoft\Windows\CurrentVersion\RunOnce
lsval
quit
INNER
sudo hivexsh -w /mnt/w/Windows/System32/config/SOFTWARE <<'INNER'
cd \Microsoft\Windows\CurrentVersion\RunOnce
setval 1
C4Resume
string:cmd.exe /c for %d in (D E F G H) do if exist %d:\C4PREP\setup3.ps1 powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File %d:\C4PREP\setup3.ps1
quit
INNER
echo "after:"
sudo hivexsh /mnt/w/Windows/System32/config/SOFTWARE <<'INNER'
cd \Microsoft\Windows\CurrentVersion\RunOnce
lsval
quit
INNER
sudo umount /mnt/w
sudo qemu-nbd --disconnect /dev/nbd0 >/dev/null
