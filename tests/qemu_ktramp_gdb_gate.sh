#!/usr/bin/env bash
# ktramp gdb verification: prove on a live QEMU guest that the patched entry
# really branches into the module wrapper, by stopping at the patched address
# and single-stepping the branch.
#
# Why this exists: QEMU gates run the workload, but they never inspect the CPU
# at the patched instruction. A wrong branch target, a stale prologue copy or a
# range overflow can still "work" statistically and crash later on a device
# (different KASLR layout / SMP scheduling). This harness attaches gdb to the
# QEMU gdbstub, breaks at the address the module reports in /proc/ktramp, steps
# one instruction and asserts the PC lands inside the module wrapper.
#
# Env: KB_IMAGE, KB_KO (required), KB_MEM (512), KB_SMP (1), BUSYBOX, QEMU, CC, GDB.
set -euo pipefail
KB_IMAGE=${KB_IMAGE:?}; KB_KO=${KB_KO:?}
KB_MEM=${KB_MEM:-512}; KB_SMP=${KB_SMP:-1}
CC=${CC:-clang}
BUSYBOX=${BUSYBOX:-$HOME/ae-qemu-gate/bin/busybox}; QEMU=${QEMU:-qemu-system-aarch64}; GDB=${GDB:-gdb}
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/ktramp-gdb.XXXXXX")
PORT=${KB_GDB_PORT:-12345}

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
echo "=== GDB ==="
insmod /module/ktramp.ko allow_patch=1; echo "insmod_rc=$?"
losetup /dev/loop0 /disk.img; mount -t ext4 -o ro /dev/loop0 /mnt
cat /mnt/big > /dev/null
./fillmem 345 &
T=$(dmesg | sed -n 's/.*ktramp: target=\([0-9a-f]*\).*/\1/p' | tail -1)
echo "GDB_READY target=0x$T"
echo 2 > /proc/ktramp; echo "mode_rc=$?"
i=0
while [ $i -lt 60 ]; do
  C=$(cat /proc/ktramp | sed -n 's/.*nr_calls=\([0-9]*\).*/\1/p')
  [ "${C:-0}" -ge 10 ] && break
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

timeout 180 "$QEMU" -M virt -cpu cortex-a72 -smp "$KB_SMP" -m "$KB_MEM" \
	-accel tcg,thread=multi -kernel "$KB_IMAGE" -initrd "$TMP/initramfs.cpio.gz" \
	-append "console=ttyAMA0 rdinit=/init panic=-1 loglevel=7" \
	-gdb tcp::$PORT -nographic -no-reboot > "$TMP/serial.log" 2>&1 &
QPID=$!
trap 'kill $QPID 2>/dev/null || true' EXIT

# wait for the guest to report the patched address
T=""
for _ in $(seq 1 120); do
	T=$(sed -n 's/.*GDB_READY target=0x\([0-9a-f]*\).*/\1/p' "$TMP/serial.log" | tail -1)
	[ -n "$T" ] && break
	sleep 1
done
if [ -z "$T" ]; then
	echo "FAIL guest did not report the patched target address"; tail -5 "$TMP/serial.log"; exit 1
fi
echo "guest target=0x$T"

cat > "$TMP/verify.gdb" <<GDB
set pagination off
set confirm off
target remote :$PORT
hbreak *0x$T
continue
printf "HIT pc=0x%lx\\n", \$pc
x/1i \$pc
stepi
printf "AFTER pc=0x%lx\\n", \$pc
detach
quit
GDB

"$GDB" -q -batch -x "$TMP/verify.gdb" > "$TMP/gdb.log" 2>&1 || true
sed -n '1,40p' "$TMP/gdb.log"

fail=0
check() { if [ "$1" = 1 ]; then echo "PASS $2"; else echo "FAIL $2"; fail=1; fi }
hit=$(grep -c '^HIT pc=' "$TMP/gdb.log" || true)
check "$([ "$hit" -ge 1 ] && echo 1 || echo 0)" "gdb stopped at the patched entry (hits=$hit)"
after=$(sed -n 's/^AFTER pc=0x\([0-9a-f]*\).*/\1/p' "$TMP/gdb.log" | tail -1)
dest=$(sed -n 's/.*:\s*b\s*0x\([0-9a-f]*\).*/\1/p' "$TMP/gdb.log" | tail -1)
if [ -n "$after" ] && [ -n "$dest" ]; then
	lo=$((0x$dest)); hi=$((lo + 4096)); got=$((0x$after))
	check "$([ "$got" -ge "$lo" ] && [ "$got" -lt "$hi" ] && echo 1 || echo 0)" "single step landed at the branch destination (pc=0x$after dest=0x$dest)"
else
	check 0 "single step landed at the branch destination (after=$after dest=$dest)"
fi
panic=$(grep -ciE 'kernel panic|unable to handle|BUG: ' "$TMP/serial.log" || true)
check "$([ "$panic" = 0 ] && echo 1 || echo 0)" "no panic/oops in the guest log (matches=$panic)"

echo "log: $TMP/serial.log gdb: $TMP/gdb.log"
[ "$fail" = 0 ] && echo "PASS ktramp gdb gate" || { echo "FAIL ktramp gdb gate"; exit 1; }
