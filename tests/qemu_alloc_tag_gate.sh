#!/usr/bin/env bash
# alloc_tag 1.1.0 gate: 7.4 mm/alloc_tag.c semantics (per-callsite tag,
# per-cpu bytes/calls, add-on-success, sub-on-free by stored reference)
# proven on the real allocation path.
#
# One boot: insmod, reset, guest mmaps+touches 8 MiB (live_bytes must
# rise), munmaps it (must fall back), detach by rmmod.
#
# Env: KB_IMAGE, KB_KO (required), KB_MEM (512), BUSYBOX, QEMU, CC.
set -euo pipefail
KB_IMAGE=${KB_IMAGE:?}; KB_KO=${KB_KO:?}
KB_MEM=${KB_MEM:-512}
CC=${CC:-clang}
BUSYBOX=${BUSYBOX:-$HOME/ae-qemu-gate/bin/busybox}; QEMU=${QEMU:-qemu-system-aarch64}
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/alloc-tag.XXXXXX")

"$CC" -O2 -static -nostdlib -fno-stack-protector -ffreestanding \
      -Wl,-e,_start -o "$TMP/alloc_tag_guest" "$HERE/alloc_tag_guest.c"
chmod 755 "$TMP/alloc_tag_guest"

ROOT=$TMP/root
mkdir -p "$ROOT"/{bin,proc,sys,dev,tmp,module,mnt}
cp -f "$BUSYBOX" "$ROOT/bin/busybox"; chmod 755 "$ROOT/bin/busybox"
for a in sh mount insmod rmmod cat echo grep sleep mknod mkdir sync sed tail; do
	ln -sf busybox "$ROOT/bin/$a"
done
cp -f "$KB_KO" "$ROOT/module/alloc_tag.ko"
cp -f "$TMP/alloc_tag_guest" "$ROOT/alloc_tag_guest"; chmod 755 "$ROOT/alloc_tag_guest"
cat > "$ROOT/init" <<'INIT'
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t tmpfs tmpfs /tmp
for x in 'null 1 3' 'zero 1 5' 'console 5 1' 'kmsg 1 11'; do set -- $x; mknod /dev/$1 c $2 $3 2>/dev/null; done
echo "=== alloc_tag gate ==="
insmod /module/alloc_tag.ko; echo "insmod_rc=$?"
echo 0 > /proc/alloc_tag; echo "reset_rc=$?"
cat /proc/alloc_tag | sed 's/^/S /'
/alloc_tag_guest; echo "guest_rc=$?"
echo "=== FINAL ==="
cat /proc/alloc_tag | sed 's/^F /'
rmmod alloc_tag; echo "rmmod_rc=$?"
[ -f /proc/alloc_tag ] && echo proc_still_present || echo proc_gone
grep -q '^alloc_tag ' /proc/modules && echo module_still_loaded || echo module_gone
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
phase() { awk -v t="$1" '$0 ~ "^PH "t" " {f=1} f {print} $0 ~ "^PHEND "t {f=0}' "$TMP/serial.txt"; }
field() { echo "$2" | sed -n 's/.*\b'"$1"'=\([^ ]*\).*/\1/p' | head -1; }
fail=0
check() { if [ "$1" = 1 ]; then echo "PASS $2"; else echo "FAIL $2"; fail=1; fi }

B=$(phase before); H=$(phase held); A=$(phase after)
b=$(field total_live_bytes "$B"); h=$(field total_live_bytes "$H"); a=$(field total_live_bytes "$A")
echo "live_bytes before=$b held=$h after=$a"

check "$([ -n "$b" ] && [ -n "$h" ] && [ "$h" -ge $((b + 4194304)) ] && echo 1 || echo 0)" \
      "alloc charged live bytes (before=$b held=$h, need >= +4MiB)"
check "$([ -n "$a" ] && [ "$a" -le $((b + 1048576)) ] && echo 1 || echo 0)" \
      "free uncharged live bytes (after=$a, before=$b, tolerance 1MiB)"
check "$([ "$(field unresolved "$A")" = 0 ] && echo 1 || echo 0)" \
      "hooks resolved (unresolved=$(field unresolved "$A"))"
check "$([ "$(field allocs "$H")" -gt 0 ] && echo 1 || echo 0)" \
      "allocs counted on success path (held allocs=$(field allocs "$H"))"
check "$([ "$(field frees "$A")" -gt 0 ] && echo 1 || echo 0)" \
      "frees counted by stored reference (after frees=$(field frees "$A"))"

c_guest=$(grep -c '^GUEST_DONE$' "$TMP/serial.txt" || true)
c_rmmod=$(grep -c '^rmmod_rc=0$' "$TMP/serial.txt" || true)
c_gone=$(grep -c '^proc_gone$' "$TMP/serial.txt" || true)
c_mod=$(grep -c '^module_gone$' "$TMP/serial.txt" || true)
check "$([ "$c_guest" = 1 ] && [ "$c_rmmod" = 1 ] && [ "$c_gone" = 1 ] && [ "$c_mod" = 1 ] && echo 1 || echo 0)" \
      "guest done + rmmod clean (guest=$c_guest rmmod=$c_rmmod proc_gone=$c_gone module_gone=$c_mod)"

echo "log: $TMP/serial.log"
oops=$((grep -cE 'Internal error|BRK handler|Kernel panic|Unable to handle|Oops' "$TMP"/serial*.log 2>/dev/null || true) | awk -F: '{s+=$NF} END {print s+0}')
check "$([ "${oops:-0}" = 0 ] && echo 1 || echo 0)" "no oops/panic in the guest log (matches=$oops)"
[ "$fail" = 0 ] && echo "PASS alloc_tag gate" || { echo "FAIL alloc_tag gate"; exit 1; }
