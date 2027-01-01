#!/bin/bash
cd $HOME
exec qemu-system-x86_64 -name server-build -enable-kvm -machine q35,accel=kvm -cpu host -smp 4 -m 4096 \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
  -drive if=pflash,format=raw,file=$HOME/images/server-2025-vars.fd \
  -drive file=$HOME/images/server-2025.qcow2,if=ide,format=qcow2 \
  -drive file=$HOME/build/server2025.iso,media=cdrom,readonly=on \
  -drive file=$HOME/iso/payload.iso,media=cdrom,readonly=on \
  -drive file=$HOME/iso/att-srv.iso,media=cdrom,readonly=on \
  -drive file=$HOME/images/virtio-trigger-srv.qcow2,if=virtio,format=qcow2 \
  -netdev user,id=n0,restrict=on -device virtio-net-pci,netdev=n0,mac=52:54:00:12:34:56 \
  -netdev user,id=n1,restrict=on -device virtio-net-pci,netdev=n1,mac=52:54:00:12:34:57 \
  -device qemu-xhci,id=xhci -device usb-tablet,bus=xhci.0 \
  -vga std -display none -vnc 127.0.0.1:1 \
  -monitor unix:$HOME/qmon-server.sock,server,nowait
