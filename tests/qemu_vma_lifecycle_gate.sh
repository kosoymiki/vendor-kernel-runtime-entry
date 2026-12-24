#!/usr/bin/env bash
# vma_wrap 1.1.0 lifecycle gate: per-mm VMA registry backported from 7.4
# mm/vma.c semantics, proven on the real VMA lifecycle operations.
#
# One boot:
#   insmod allow_patch=1, attach (write 1), run the lifecycle guest
#   (adjacent same-file mmaps -> merge, interior munmap -> split,
#   partial mprotect -> split+modify, mremap grow, brk grow, fork+exit
#   child -> mm drop), detach, rmmod.
# Asserts the /proc/vma_wrap counters recorded after the last phase.
#
# Env: KB_IMAGE, KB_KO (required), KB_MEM (512), BUSYBOX, QEMU, CC.
set -euo pipefail
KB_IMAGE=${KB_IMAGE:?}; KB_KO=${KB_KO:?}
KB_MEM=${KB_MEM:-512}
CC=${CC:-clang}
BUSYBOX=${BUSYBOX:-$HOME/ae-qemu-gate/bin/busybox}; QEMU=${QEMU:-qemu-system-aarch64}
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/vma-lifecycle.XXXXXX")

"$CC" -O2 -static -nostdlib -fno-stack-protector -ffreestanding \
      -Wl,-e,_start -o "$TMP/vma_lifecycle_guest" "$HERE/vma_lifecycle_guest.c"
chmod 755 "$TMP/vma_lifecycle_guest"

ROOT=$TMP/root
mkdir -p "$ROOT"/{bin,proc,sys,dev,tmp,module,mnt}
cp -f "$BUSYBOX" "$ROOT/bin/busybox"; chmod 755 "$ROOT/bin/busybox"
for a in sh mount insmod rmmod cat echo grep sleep mknod mkdir sync sed tail; do
	ln -sf busybox "$ROOT/bin/$a"
done
cp -f "$KB_KO" "$ROOT/module/vma_wrap.ko"
cp -f "$TMP/vma_lifecycle_guest" "$ROOT/vma_lifecycle_guest"; chmod 755 "$ROOT/vma_lifecycle_guest"
cat > "$ROOT/init" <<'INIT'
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t tmpfs tmpfs /tmp
for x in 'null 1 3' 'zero 1 5' 'console 5 1' 'kmsg 1 11'; do set -- $x; mknod /dev/$1 c $2 $3 2>/dev/null; done
echo "=== VMA lifecycle gate ==="
insmod /module/vma_wrap.ko allow_patch=1; echo "insmod_rc=$?"
cat /proc/vma_wrap | sed 's/^/S /'
echo 1 > /proc/vma_wrap; echo "attach_rc=$?"
cat /proc/vma_wrap | sed 's/^/S /'
/vma_lifecycle_guest; echo "guest_rc=$?"
echo "=== FINAL ==="
cat /proc/vma_wrap | sed 's/^/F /'
echo 0 > /proc/vma_wrap; echo "detach_rc=$?"
cat /proc/vma_wrap | sed 's/^/D /'
rmmod vma_wrap; echo "rmmod_rc=$?"
[ -f /proc/vma_wrap ] && echo proc_still_present || echo proc_gone
grep -q '^vma_wrap ' /proc/modules && echo module_still_loaded || echo module_gone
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
F=$(grep '^F vma_wrap ' "$TMP/serial.txt" | tail -1 || true)
FH=$(grep '^F hooks=' "$TMP/serial.txt" | tail -1 || true)
FR=$(grep '^F mmreg ' "$TMP/serial.txt" | tail -1 || true)
field() { echo "$1" | sed -n 's/.*\b'"$2"'=\([^ ]*\).*/\1/p' | head -1; }
fail=0
check() { if [ "$1" = 1 ]; then echo "PASS $2"; else echo "FAIL $2"; fail=1; fi }
ge() { [ "${1:-0}" -ge "$2" ] 2>/dev/null && echo 1 || echo 0; }

echo "FINAL: $F"
echo "HOOKS: $FH"
echo "MMREG: $FR"

check "$([ "$(field "$FH" mprotect)" = 1 ] && [ "$(field "$FH" mremap)" = 1 ] && [ "$(field "$FH" exit)" = 1 ] && echo 1 || echo 0)" \
      "hooks registered (mprotect/mremap/exit)"
check "$([ "$(field "$FH" munmap)" = 1 ] || [ "$(field "$FH" munmap)" = 0 ] && echo 1 || echo 0)" \
      "munmap hook state readable (munmap=$(field "$FH" munmap))"
check "$(ge "$(field "$FR" ins)" 3)" "registry inserts (ins=$(field "$FR" ins))"
check "$(ge "$(( $(field "$FR" mergeL) + $(field "$FR" mergeB) ))" 1)" \
      "adjacent same-file mmap merged (mergeL=$(field "$FR" mergeL) mergeB=$(field "$FR" mergeB))"
check "$(ge "$(field "$FR" splits)" 1)" "interior munmap/mprotect split the shadow (splits=$(field "$FR" splits))"
check "$(ge "$(field "$FR" modifys)" 1)" "partial mprotect modified shadow prot (modifys=$(field "$FR" modifys))"
check "$(ge "$(field "$FR" mremaps)" 1)" "mremap moved the shadow record (mremaps=$(field "$FR" mremaps))"
check "$(ge "$(field "$FR" removes)" 1)" "munmap/mremap removed shadow ranges (removes=$(field "$FR" removes))"
check "$(ge "$(field "$FR" drops)" 1)" "child exit dropped its mm slot (drops=$(field "$FR" drops))"

c_detach=$(grep -c '^detach_rc=0$' "$TMP/serial.txt" || true)
c_rmmod=$(grep -c '^rmmod_rc=0$' "$TMP/serial.txt" || true)
c_gone=$(grep -c '^proc_gone$' "$TMP/serial.txt" || true)
c_mod=$(grep -c '^module_gone$' "$TMP/serial.txt" || true)
c_guest=$(grep -c '^GUEST_DONE$' "$TMP/serial.txt" || true)
check "$([ "$c_guest" = 1 ] && [ "$c_detach" = 1 ] && [ "$c_rmmod" = 1 ] && [ "$c_gone" = 1 ] && [ "$c_mod" = 1 ] && echo 1 || echo 0)" \
      "guest done + detach/rmmod clean (guest=$c_guest detach=$c_detach rmmod=$c_rmmod proc_gone=$c_gone module_gone=$c_mod)"

echo "log: $TMP/serial.log"
oops=$((grep -cE 'Internal error|BRK handler|Kernel panic|Unable to handle|Oops' "$TMP"/serial*.log 2>/dev/null || true) | awk -F: '{s+=$NF} END {print s+0}')
check "$([ "${oops:-0}" = 0 ] && echo 1 || echo 0)" "no oops/panic in the guest log (matches=$oops)"
[ "$fail" = 0 ] && echo "PASS vma lifecycle gate" || { echo "FAIL vma lifecycle gate"; exit 1; }
