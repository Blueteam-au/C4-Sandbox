#!/bin/bash
set -euo pipefail
test -f "/usr/share/zoneinfo/$TIMEZONE"
ln -sf "/usr/share/zoneinfo/$TIMEZONE" /etc/localtime
chmod 0644 /boot/c4/kernel
install -m 0755 /opt/c4/init /init
chmod 0755 /opt/c4/session
rm /opt/c4/{init,pack.sh}
cd /
# Do not ship build-time resolver settings, host names or pseudo filesystems.
find . -xdev \( -path ./usr/lib/modules -o -path ./boot -o -path ./dev -o -path ./proc \
  -o -path ./sys -o -path ./run -o -path ./etc/resolv.conf -o -path ./etc/hosts \
  -o -path ./etc/hostname -o -path ./.dockerenv \) -prune -o -print > /tmp/contents
cpio -o --quiet -H newc < /tmp/contents | gzip -1 > /boot/c4/guest.gz
# Leave room in the worker's tmpfs for the submitted file and its archive.
test "$(stat -c %s /boot/c4/guest.gz)" -lt $(((SCRATCH_MIB - 32) * 1024 * 1024))
