#!/usr/bin/env bash
# ktramp a10 probe: one boot in the regime that produced the UBSAN trap (branch 9)
# (brk #0x5512 in wrap). Purpose: read the oob=<mg>,<lv> clamp counters and the
# guest log for BRK/oops without running the full seven-boot gate.
#
# This script is intentionally single-vCPU (-smp 1, tcg single-thread) and must
# be launched with `nice -n 19` only after a pre-flight check (load average,
# free RAM, no other QEMU/build running): the host kernel has panic_on_oops=1
# and kernel.panic_on_rcu_stall=1, so heavy load can reboot the phone.
#
# Env: KB_IMAGE, KB_KO (required), KB_MEM (512), BUSYBOX, QEMU, CC.
set -euo pipefail
KB_IMAGE=${KB_IMAGE:?}; KB_KO=${KB_KO:?}
KB_MEM=${KB_MEM:-512}
CC=${CC:-clang}
BUSYBOX=${BUSYBOX:-$HOME/ae-qemu-gate/bin/busybox}; QEMU=${QEMU:-qemu-system-aarch64}
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/ktramp-a10.XXXXXX")

truncate -s 40M "$TMP/disk.img"
mke2fs -t ext4 -F -q -b 4096 "$TMP/disk.img" >/dev/null 2>&1
truncate -s 32M "$TMP/bigfile"
debugfs -w -R "write $TMP/bigfile big" "$TMP/disk.img" >/dev/null 2>&1
"$CC" -O2 -static -nostdlib -fno-stack-protector -ffreestanding \
      -Wl,-e,_start -o "$TMP/fillmem" "$HERE/fillmem.c"; chmod 755 "$TMP/fillmem"

ROOT=$TMP/root
mkdir -p "$ROOT"/{bin,proc,sys,dev,tmp,module,mnt}
cp -f "$BUSYBOX" "$ROOT/bin/busybox"; chmod 755 "$ROOT/bin/busybox"
for a in sh mount insmod rmmod cat echo dmesg grep sleep mknod mkdir sync losetup sed tail cut; do
	ln -sf busybox "$ROOT/bin/$a"
done
cp -f "$KB_KO" "$ROOT/module/ktramp.ko"
cp -f "$TMP/disk.img" "$ROOT/disk.img"
cp -f "$TMP/fillmem" "$ROOT/fillmem"; chmod 755 "$ROOT/fillmem"
cat > "$ROOT/init" <<'INIT'
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t tmpfs tmpfs /tmp
for x in 'null 1 3' 'zero 1 5' 'console 5 1' 'kmsg 1 11'; do set -- $x; mknod /dev/$1 c $2 $3 2>/dev/null; done
mknod /dev/loop0 b 7 0 2>/dev/null
echo "=== A10 ==="
insmod /module/ktramp.ko allow_patch=1; echo "insmod_rc=$?"
losetup /dev/loop0 /disk.img; mount -t ext4 -o ro /dev/loop0 /mnt; echo "mount_rc=$?"
cat /mnt/big > /dev/null
./fillmem 345 &
echo a10 > /proc/ktramp; echo "mode_rc=$?"
i=0
while [ $i -lt 120 ]; do
  C=$(cat /proc/ktramp | sed -n 's/.*nr_calls=\([0-9]*\).*/\1/p')
  [ "${C:-0}" -ge 40 ] && break
  sleep 1; i=$((i+1))
done
echo "=== COUNTERS ==="
cat /proc/ktramp
echo "=== DONE ==="
echo 0 > /proc/ktramp
rmmod ktramp; echo "rmmod_rc=$?"
while true; do sleep 5; done
INIT
chmod 755 "$ROOT/init"
( cd "$ROOT" && find . -print0 | cpio --null -o -H newc 2>/dev/null | gzip -1 > "$TMP/initramfs.cpio.gz" )

timeout 180 nice -n 19 "$QEMU" -M virt -cpu cortex-a72 -smp 1 -m "$KB_MEM" \
	-accel tcg,thread=single -kernel "$KB_IMAGE" -initrd "$TMP/initramfs.cpio.gz" \
	-append "console=ttyAMA0 panic_on_oops=1 rdinit=/init panic=-1 loglevel=7" \
	-nographic -no-reboot > "$TMP/serial.log" 2>&1 || true

tr -d '\r' < "$TMP/serial.log" > "$TMP/serial.txt"
echo "=== oob / trap check ==="
grep -E "oob=|BRK handler|Internal error|Kernel panic|no index clamp" "$TMP/serial.txt" | tail -5 || true
grep -qE "BRK handler|Internal error|Kernel panic" "$TMP/serial.txt" && { echo "FAIL: guest trapped/panicked"; echo "log: $TMP/serial.log"; exit 1; }
echo "PASS: no trap in the a10 probe"
echo "log: $TMP/serial.log"
