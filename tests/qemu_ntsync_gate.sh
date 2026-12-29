#!/usr/bin/env bash
# ntsync 1.0.0 gate: /dev/ntsync sem/mutex/event objects, wait_any acquire,
# event wait/timeout — proven against the 7.4 UAPI.
#
# One boot: insmod, guest runs the sequence, rmmod.
# Env: KB_IMAGE, KB_KO (required), KB_MEM (512), BUSYBOX, QEMU, CC.
set -euo pipefail
KB_IMAGE=${KB_IMAGE:?}; KB_KO=${KB_KO:?}
KB_MEM=${KB_MEM:-512}
CC=${CC:-clang}
BUSYBOX=${BUSYBOX:-$HOME/ae-qemu-gate/bin/busybox}; QEMU=${QEMU:-qemu-system-aarch64}
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/ntsync-gate.XXXXXX")

"$CC" -O2 -static -nostdlib -fno-stack-protector -ffreestanding \
      -Wl,-e,_start -o "$TMP/ntsync_guest" "$HERE/ntsync_guest.c"
chmod 755 "$TMP/ntsync_guest"

ROOT=$TMP/root
mkdir -p "$ROOT"/{bin,proc,sys,dev,tmp,module,mnt}
cp -f "$BUSYBOX" "$ROOT/bin/busybox"; chmod 755 "$ROOT/bin/busybox"
for a in sh mount insmod rmmod cat echo grep sleep mknod mkdir sync sed tail head cut; do
	ln -sf busybox "$ROOT/bin/$a"
done
cp -f "$KB_KO" "$ROOT/module/ntsync.ko"
cp -f "$TMP/ntsync_guest" "$ROOT/ntsync_guest"; chmod 755 "$ROOT/ntsync_guest"
cat > "$ROOT/init" <<'INIT'
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t tmpfs tmpfs /tmp
for x in 'null 1 3' 'zero 1 5' 'console 5 1' 'kmsg 1 11'; do set -- $x; mknod /dev/$1 c $2 $3 2>/dev/null; done
# /dev is a fresh devtmpfs-less rootfs: make the node after insmod via mknod
# using the minor printed by the module is fragile; devtmpfs is mounted by
# the kernel for /dev when CONFIG_DEVTMPFS_MOUNT=y. Fallback: mknod from
# /sys/class/misc if present is handled by the guest open retry loop.
echo "=== ntsync gate ==="
insmod /module/ntsync.ko; echo "insmod_rc=$?"
# devtmpfs is not populated in this initramfs: create the node by hand.
# misc minor is printed by the module; read it from dmesg (char 10:<minor>).
MINOR=$(cat /sys/class/misc/ntsync/dev 2>/dev/null | cut -d: -f2)
[ -z "$MINOR" ] && MINOR=$(head -c 65536 /dev/kmsg 2>/dev/null | grep -a 'ntsync: ready' | tail -1 | sed 's/.*minor=//;s/[^0-9].*//')
[ -z "$MINOR" ] && MINOR=124
echo "minor=$MINOR"
mknod /dev/ntsync c 10 $MINOR 2>/dev/null
ls -l /dev/ntsync 2>/dev/null | sed 's|^|DEV |'
/ntsync_guest; echo "guest_rc=$?"
dmesg | grep -a ntsync | tail -5 | sed 's|^|K |'
rmmod ntsync; echo "rmmod_rc=$?"
grep -q '^ntsync ' /proc/modules && echo module_still_loaded || echo module_gone
echo "=== DONE ==="
echo o > /proc/sysrq-trigger 2>/dev/null; while true; do sleep 5; done
INIT
chmod 755 "$ROOT/init"
( cd "$ROOT" && find . -print0 | cpio --null -o -H newc 2>/dev/null | gzip -1 > "$TMP/initramfs.cpio.gz" )
timeout 600 "$QEMU" -M virt -cpu cortex-a72 -smp "${KB_SMP:-1}" -m "$KB_MEM" \
	-accel tcg,thread=${KB_TCG_THREADS:-single} -kernel "$KB_IMAGE" \
	-initrd "$TMP/initramfs.cpio.gz" \
	-append "console=ttyAMA0 ${KB_EXTRA_APPEND:-panic_on_oops=1} rdinit=/init panic=-1 loglevel=7 ${KB_CPU_APPEND:-}" \
	-nographic -no-reboot > "$TMP/serial.log" 2>&1 || true

tr -d '\r' < "$TMP/serial.log" > "$TMP/serial.txt"
fail=0
check() { if [ "$1" = 1 ]; then echo "PASS $2"; else echo "FAIL $2"; fail=1; fi }
has() { grep -qc "$1" "$TMP/serial.txt" >/dev/null 2>&1 && echo 1 || echo 0; }
hasre() { grep -qE "$1" "$TMP/serial.txt" >/dev/null 2>&1 && echo 1 || echo 0; }

echo "--- guest ---"
grep -aE '^(dev|create_|wait_any|sem_release|event_)' "$TMP/serial.txt" | cut -c1-200 || true

check "$(hasre '^dev=[0-9]+$')" "device opened"
check "$(hasre '^create_sem_fd=[0-9]+$')" "sem created"
check "$(has '^wait_any_acquire=0$')" "wait_any acquired sem"
check "$(has '^sem_release=0$')" "sem released"
check "$(hasre '^create_event_fd=[0-9]+$')" "event created"
check "$(has '^event_set=0$')" "event set"
check "$(has '^event_wait=0$')" "event wait succeeded after set"
check "$(has '^event_timeout=-110$')" "event wait timed out after reset (-ETIMEDOUT)"

c_guest=$(grep -c '^GUEST_DONE$' "$TMP/serial.txt" || true)
c_rmmod=$(grep -c '^rmmod_rc=0$' "$TMP/serial.txt" || true)
c_mod=$(grep -c '^module_gone$' "$TMP/serial.txt" || true)
check "$([ "$c_guest" = 1 ] && [ "$c_rmmod" = 1 ] && [ "$c_mod" = 1 ] && echo 1 || echo 0)" \
      "guest done + rmmod clean (guest=$c_guest rmmod=$c_rmmod module_gone=$c_mod)"

echo "log: $TMP/serial.log"
oops=$((grep -cE 'Internal error|BRK handler|Kernel panic|Unable to handle|Oops' "$TMP"/serial*.log 2>/dev/null || true) | awk -F: '{s+=$NF} END {print s+0}')
check "$([ "${oops:-0}" = 0 ] && echo 1 || echo 0)" "no oops/panic in the guest log (matches=$oops)"
[ "$fail" = 0 ] && echo "PASS ntsync gate" || { echo "FAIL ntsync gate"; exit 1; }
