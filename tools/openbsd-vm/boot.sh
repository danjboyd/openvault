#!/bin/sh
# Boot an installed OpenBSD image headless, with guest sshd on 127.0.0.1:2222.
# Usage: boot.sh WORKDIR   (WORKDIR holds obsd.qcow2 from install.py)
set -eu
cd "$1"
exec qemu-system-x86_64 -enable-kvm -m 3072 -smp 2 -display none \
  -serial file:console.log -monitor none -daemonize -pidfile qemu.pid \
  -drive if=virtio,file=obsd.qcow2,format=qcow2 \
  -netdev user,id=n0,hostfwd=tcp:127.0.0.1:2222-:22 \
  -device virtio-net-pci,netdev=n0
