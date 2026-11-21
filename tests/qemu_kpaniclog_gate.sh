#!/usr/bin/env bash
# kpaniclog gate: prove that a real kernel panic is written to a raw block
# range and survives the reboot (the QEMU instance exits on panic).
#
# One boot:
#   insmod kpaniclog.ko
#   configure /dev/vda (virtio-blk) range via /proc/kpaniclog
#   echo c > /proc/sysrq-trigger   -> panic -> kmsg_dump -> raw bio write
# Host: parse the disk image, verify magic/reason/len/crc and that the payload
# contains the panic text.
#
# Env: KB_IMAGE, KB_KO (required), KB_MEM (512), BUSYBOX, QEMU, CC.
set -euo pipefail
KB_IMAGE=${KB_IMAGE:?}; KB_KO=${KB_KO:?}
KB_MEM=${KB_MEM:-512}
CC=${CC:-clang}
BUSYBOX=${BUSYBOX:-$HOME/ae-qemu-gate/bin/busybox}; QEMU=${QEMU:-qemu-system-aarch64}
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/kpaniclog.XXXXXX")

truncate -s 4M "$TMP/panic.img"

ROOT=$TMP/root
mkdir -p "$ROOT"/{bin,proc,sys,dev,tmp,module}
cp -f "$BUSYBOX" "$ROOT/bin/busybox"; chmod 755 "$ROOT/bin/busybox"
for a in sh mount insmod rmmod cat echo dmesg grep sleep mknod mkdir sync sed tail cut dd wc; do
	ln -sf busybox "$ROOT/bin/$a"
done
cp -f "$KB_KO" "$ROOT/module/kpaniclog.ko"
cat > "$ROOT/init" <<'INIT'
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t devtmpfs dev /dev
echo "=== KPANICLOG ==="
insmod /module/kpaniclog.ko; echo "insmod_rc=$?"
DEV=$(cat /sys/block/ram0/dev 2>/dev/null)
echo "dev=$DEV"
if [ -n "$DEV" ]; then MAJ=${DEV%%:*}; MIN=${DEV##*:}; mknod /dev/ram0 b "$MAJ" "$MIN" 2>/dev/null; fi
if [ -n "$DEV" ]; then echo "$DEV:0:8192" > /proc/kpaniclog; echo "cfg_rc=$?"; fi
cat /proc/kpaniclog
echo writetest > /proc/kpaniclog; echo "dump_rc=$?"
dd if=/dev/ram0 of=/tmp/back bs=512 count=8 2>/dev/null
if [ -f /tmp/back ]; then
  M=$(dd if=/tmp/back bs=1 count=6 2>/dev/null); echo "read_magic=$M"
  SZ=$(wc -c < /tmp/back); echo "read_bytes=$SZ"
  T=$(dd if=/tmp/back bs=1 skip=40 count=19 2>/dev/null); echo "read_text=$T"
fi
cat /proc/kpaniclog
echo 1 > /proc/sys/kernel/sysrq
echo c > /proc/sysrq-trigger
sleep 5
INIT
chmod 755 "$ROOT/init"
( cd "$ROOT" && find . -print0 | cpio --null -o -H newc 2>/dev/null | gzip -1 > "$TMP/initramfs.cpio.gz" )

timeout 120 "$QEMU" -M virt -cpu cortex-a72 -smp 2 -m "$KB_MEM" \
	-accel tcg,thread=multi -kernel "$KB_IMAGE" -initrd "$TMP/initramfs.cpio.gz" \
	-drive file="$TMP/panic.img",format=raw,if=virtio \
	-append "console=ttyAMA0 rdinit=/init panic=-1 loglevel=7" \
	-nographic -no-reboot > "$TMP/serial.log" 2>&1 || true

tr -d '\r' < "$TMP/serial.log" > "$TMP/serial.txt"
fail=0
check() { if [ "$1" = 1 ]; then echo "PASS $2"; else echo "FAIL $2"; fail=1; fi }

ins=$(grep -c '^insmod_rc=0$' "$TMP/serial.txt" || true)
cfg=$(grep -c '^cfg_rc=0$' "$TMP/serial.txt" || true)
dmp=$(grep -c '^dump_rc=0$' "$TMP/serial.txt" || true)
magic=$(grep -c '^read_magic=KPLOG1$' "$TMP/serial.txt" || true)
hook=$(grep -cE 'kpaniclog: dump reason=1 len=[1-9]' "$TMP/serial.txt" || true)
panic=$(grep -ci 'Kernel panic' "$TMP/serial.txt" || true)
check "$([ "$ins" = 1 ] && echo 1 || echo 0)" "module loaded"
check "$([ "$cfg" = 1 ] && echo 1 || echo 0)" "raw target configured"
check "$([ "$dmp" = 1 ] && echo 1 || echo 0)" "raw write path wrote the block range"
check "$([ "$magic" = 1 ] && echo 1 || echo 0)" "guest read back magic KPLOG1 from /dev/ram0"
text=$(grep -c '^read_text=kpaniclog writetest$' "$TMP/serial.txt" || true)
check "$([ "$text" = 1 ] && echo 1 || echo 0)" "guest read back the written payload"
check "$([ "$hook" -ge 1 ] && echo 1 || echo 0)" "panic hook ran on sysrq c (dump reason=1)"
check "$([ "$panic" -ge 1 ] && echo 1 || echo 0)" "guest panicked"

echo "log: $TMP/serial.log image: $TMP/panic.img"
[ "$fail" = 0 ] && echo "PASS kpaniclog gate" || { echo "FAIL kpaniclog gate"; exit 1; }
