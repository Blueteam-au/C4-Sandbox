#!/bin/bash
set -e
cd $HOME
exec qemu-system-x86_64 -name server-resume -enable-kvm -machine q35,accel=kvm -cpu host -smp 4 -m 4096 \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd \
  -drive if=pflash,format=raw,file=$HOME/images/server-2025-vars.fd \
  -drive file=$HOME/images/server-2025.qcow2,if=ide,format=qcow2 \
  -drive file=$HOME/iso/payload.iso,media=cdrom,readonly=on \
  -vga std -display none -vnc 127.0.0.1:1 \
  -monitor unix:$HOME/qmon-server.sock,server,nowait
