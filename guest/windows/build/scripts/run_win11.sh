#!/bin/bash
set -e
cd $HOME
exec qemu-system-x86_64 -name win11-build -enable-kvm -machine q35,accel=kvm,smm=on -cpu host -smp 4 -m 4096 \
  -global driver=cfi.pflash01,property=secure,value=on \
  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
  -drive if=pflash,format=raw,file=$HOME/images/win11-vars.fd \
  -chardev socket,id=chrtpm,path=$HOME/images/win11-swtpm.sock \
  -tpmdev emulator,id=tpm0,chardev=chrtpm \
  -device tpm-crb,tpmdev=tpm0 \
  -drive file=$HOME/images/win11.qcow2,if=ide,format=qcow2 \
  -drive file=$HOME/build/win11.iso,media=cdrom,readonly=on \
  -drive file=$HOME/iso/payload.iso,media=cdrom,readonly=on \
  -drive file=$HOME/iso/att-win11.iso,media=cdrom,readonly=on \
  -device qemu-xhci,id=xhci -device usb-tablet,bus=xhci.0
  -vga std -display none -vnc 127.0.0.1:2 \
  -monitor unix:$HOME/qmon-win11.sock,server,nowait \
