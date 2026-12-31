#!/bin/bash
# Produce a diskless x86-64 guest. Keep only the kernel modules this VM needs.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
printf 'Acquire::Retries "3";\nAcquire::http::Timeout "25";\n' > /etc/apt/apt.conf.d/80-c4-build
apt-get update -qq
read -r -a packages <<< "$PACKAGES"
apt-get install -y --no-install-recommends "${packages[@]}"
. /etc/os-release
test "$ID:$VERSION_ID" = "$RELEASE"
# Some distribution images allocate UID 1000 to a default user.
if [[ -n $DEFAULT_USER && $(id -u "$DEFAULT_USER" 2>/dev/null || true) == 1000 ]]; then
  userdel -r "$DEFAULT_USER"
fi
kernel=$(apt-cache depends "$KERNEL" | awk '/Depends: linux-image-/ {print $2; exit}')
test -n "$kernel"
version=${kernel#linux-image-}
cd /tmp
downloads=("$kernel")
for prefix in $MODULE_PACKAGES; do downloads+=("$prefix-$version"); done
apt-get download "${downloads[@]}"
for package in linux-*.deb; do
  dpkg-deb --fsys-tarfile "$package" | tar -C / --keep-directory-symlink -xf -
  rm "$package"
done
depmod "$version"
mkdir -p /boot/c4
cp "/boot/vmlinuz-$version" /boot/c4/kernel
for module in $MODULES; do
  modprobe --show-depends --set-version "$version" "$module" | awk '/^insmod / {print $2}'
done | awk '!seen[$0]++' > /opt/c4/modules
test -s /opt/c4/modules
# Unpack into an existing directory. initramfs cannot create missing parent directories.
while read -r module; do cp "$module" /opt/c4/; done < /opt/c4/modules
sed -i 's|.*/|/opt/c4/|' /opt/c4/modules
rm -f /opt/c4/build.sh
rm -rf /usr/lib/modules
useradd --create-home --uid 1000 --shell /bin/bash analyst
cd /
rm /etc/apt/apt.conf.d/80-c4-build
rm -rf var/lib/apt/lists/* var/cache/apt/* usr/share/{doc,man,locale} usr/lib/x86_64-linux-gnu/dri
