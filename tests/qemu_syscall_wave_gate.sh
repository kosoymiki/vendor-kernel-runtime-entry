#!/usr/bin/env bash
# syscall_track 1.1.0 dispatch gate: do_ni_syscall trampoline serving the
# 7.4 numbers cachestat(451)/mseal(462)/epoll_pwait2(441) from the module,
# unknown numbers falling through to the vendor -ENOSYS.
#
# One boot: insmod allow_patch=1, attach (write 1), guest calls the new
# numbers, detach (write 0), rmmod.
#
# Env: KB_IMAGE, KB_KO (required), KB_MEM (512), BUSYBOX, QEMU, CC.
set -euo pipefail
KB_IMAGE=${KB_IMAGE:?}; KB_KO=${KB_KO:?}
KB_MEM=${KB_MEM:-512}
CC=${CC:-clang}
BUSYBOX=${BUSYBOX:-$HOME/ae-qemu-gate/bin/busybox}; QEMU=${QEMU:-qemu-system-aarch64}
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/syscall-wave.XXXXXX")

"$CC" -O2 -static -nostdlib -fno-stack-protector -ffreestanding \
      -Wl,-e,_start -o "$TMP/syscall_wave_guest" "$HERE/syscall_wave_guest.c"
chmod 755 "$TMP/syscall_wave_guest"

ROOT=$TMP/root
mkdir -p "$ROOT"/{bin,proc,sys,dev,tmp,module,mnt}
cp -f "$BUSYBOX" "$ROOT/bin/busybox"; chmod 755 "$ROOT/bin/busybox"
for a in sh mount insmod rmmod cat echo grep sleep mknod mkdir sync sed tail head; do
	ln -sf busybox "$ROOT/bin/$a"
done
cp -f "$KB_KO" "$ROOT/module/syscall_track.ko"
cp -f "$TMP/syscall_wave_guest" "$ROOT/syscall_wave_guest"; chmod 755 "$ROOT/syscall_wave_guest"
cat > "$ROOT/init" <<'INIT'
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t tmpfs tmpfs /tmp
for x in 'null 1 3' 'zero 1 5' 'console 5 1' 'kmsg 1 11'; do set -- $x; mknod /dev/$1 c $2 $3 2>/dev/null; done
echo "=== syscall wave gate ==="
insmod /module/syscall_track.ko allow_patch=1; echo "insmod_rc=$?"
cat /proc/syscall_track | sed 's|^|S |' | head -3
echo 1 > /proc/syscall_track; echo "attach_rc=$?"
cat /proc/syscall_track | sed 's|^|S |' | head -3
/syscall_wave_guest; echo "guest_rc=$?"
echo "=== FINAL ==="
cat /proc/syscall_track | sed 's|^|F |' | head -4
echo 0 > /proc/syscall_track; echo "detach_rc=$?"
rmmod syscall_track; echo "rmmod_rc=$?"
[ -f /proc/syscall_track ] && echo proc_still_present || echo proc_gone
grep -q '^syscall_track ' /proc/modules && echo module_still_loaded || echo module_gone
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
F=$(grep -a '^F syscall_track ' "$TMP/serial.txt" | tail -1 || true)
field() { echo "$1" | sed -n 's/.*\b'"$2"'=\([^ ]*\).*/\1/p' | head -1; }
fail=0
check() { if [ "$1" = 1 ]; then echo "PASS $2"; else echo "FAIL $2"; fail=1; fi }
has() { grep -qc "$1" "$TMP/serial.txt" >/dev/null 2>&1 && echo 1 || echo 0; }

echo "FINAL: $F"
echo "--- guest ---"
grep -aE '^(cachestat_rc|mseal_rc|epoll_pwait2_rc|fallback460_rc)=' "$TMP/serial.txt" | cut -c1-200

csline=$(grep -a '^cachestat_rc=' "$TMP/serial.txt" | tail -1 || true)
check "$([ -n "$csline" ] && ! echo "$csline" | grep -q 'cachestat_rc=-38' && echo 1 || echo 0)" \
      "cachestat dispatched in module ($csline)"
check "$(has '^mseal_rc=0$')" "mseal sealed range (rc=0)"
check "$(has '^epoll_pwait2_rc=0$')" "epoll_pwait2 zero-timeout returned 0"
check "$(has '^fallback460_rc=-38$')" "unknown nr falls through to -ENOSYS (-38)"
check "$([ "$(field "$F" patched)" = 1 ] && echo 1 || echo 0)" \
      "trampoline patched before detach (patched=$(field "$F" patched))"
check "$([ "$(field "$F" cachestat)" -ge 1 ] 2>/dev/null && echo 1 || echo 0)" \
      "cachestat counter (cachestat=$(field "$F" cachestat))"
check "$([ "$(field "$F" mseal)" -ge 1 ] 2>/dev/null && echo 1 || echo 0)" \
      "mseal counter (mseal=$(field "$F" mseal))"

c_guest=$(grep -c '^GUEST_DONE$' "$TMP/serial.txt" || true)
c_rmmod=$(grep -c '^rmmod_rc=0$' "$TMP/serial.txt" || true)
c_gone=$(grep -c '^proc_gone$' "$TMP/serial.txt" || true)
c_mod=$(grep -c '^module_gone$' "$TMP/serial.txt" || true)
check "$([ "$c_guest" = 1 ] && [ "$c_rmmod" = 1 ] && [ "$c_gone" = 1 ] && [ "$c_mod" = 1 ] && echo 1 || echo 0)" \
      "guest done + rmmod clean (guest=$c_guest rmmod=$c_rmmod proc_gone=$c_gone module_gone=$c_mod)"

echo "log: $TMP/serial.log"
oops=$((grep -cE 'Internal error|BRK handler|Kernel panic|Unable to handle|Oops' "$TMP"/serial*.log 2>/dev/null || true) | awk -F: '{s+=$NF} END {print s+0}')
check "$([ "${oops:-0}" = 0 ] && echo 1 || echo 0)" "no oops/panic in the guest log (matches=$oops)"
[ "$fail" = 0 ] && echo "PASS syscall wave gate" || { echo "FAIL syscall wave gate"; exit 1; }
