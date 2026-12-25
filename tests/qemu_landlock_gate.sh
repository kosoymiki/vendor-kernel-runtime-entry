#!/usr/bin/env bash
# landlock_mod 1.1.0 gate: own rulesets/domains (7.4 semantics) proven on
# the real file-open path.
#
# One boot: insmod, reset, guest creates ruleset handled=13, adds rules,
# restrict-binds its domain, opens allowed/denied/control paths.
# Asserts guest markers + /proc counters (created=1 restricted>=1 denied>=1).
#
# Env: KB_IMAGE, KB_KO (required), KB_MEM (512), BUSYBOX, QEMU, CC.
set -euo pipefail
KB_IMAGE=${KB_IMAGE:?}; KB_KO=${KB_KO:?}
KB_MEM=${KB_MEM:-512}
CC=${CC:-clang}
BUSYBOX=${BUSYBOX:-$HOME/ae-qemu-gate/bin/busybox}; QEMU=${QEMU:-qemu-system-aarch64}
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/landlock-gate.XXXXXX")

"$CC" -O2 -static -nostdlib -fno-stack-protector -ffreestanding \
      -Wl,-e,_start -o "$TMP/landlock_guest" "$HERE/landlock_guest.c"
chmod 755 "$TMP/landlock_guest"

ROOT=$TMP/root
mkdir -p "$ROOT"/{bin,proc,sys,dev,tmp,module,mnt}
cp -f "$BUSYBOX" "$ROOT/bin/busybox"; chmod 755 "$ROOT/bin/busybox"
for a in sh mount insmod rmmod cat echo grep sleep mknod mkdir sync sed tail; do
	ln -sf busybox "$ROOT/bin/$a"
done
cp -f "$KB_KO" "$ROOT/module/landlock_mod.ko"
cp -f "$TMP/landlock_guest" "$ROOT/landlock_guest"; chmod 755 "$ROOT/landlock_guest"
cat > "$ROOT/init" <<'INIT'
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t tmpfs tmpfs /tmp
for x in 'null 1 3' 'zero 1 5' 'console 5 1' 'kmsg 1 11'; do set -- $x; mknod /dev/$1 c $2 $3 2>/dev/null; done
echo "=== landlock gate ==="
insmod /module/landlock_mod.ko; echo "insmod_rc=$?"
echo clear > /proc/landlock_mod; echo "clear_rc=$?"
echo 0 > /proc/landlock_mod; echo "reset_rc=$?"
cat /proc/landlock_mod | sed 's|^|S |'
/landlock_guest; echo "guest_rc=$?"
echo "=== FINAL ==="
cat /proc/landlock_mod | sed 's|^|F |'
rmmod landlock_mod; echo "rmmod_rc=$?"
[ -f /proc/landlock_mod ] && echo proc_still_present || echo proc_gone
grep -q '^landlock_mod ' /proc/modules && echo module_still_loaded || echo module_gone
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
F=$(grep '^F landlock_mod ' "$TMP/serial.txt" | tail -1 || true)
field() { echo "$1" | sed -n 's/.*\b'"$2"'=\([^ ]*\).*/\1/p' | head -1; }
fail=0
check() { if [ "$1" = 1 ]; then echo "PASS $2"; else echo "FAIL $2"; fail=1; fi }
has() { grep -qc "$1" "$TMP/serial.txt" >/dev/null 2>&1 && echo 1 || echo 0; }

echo "FINAL: $F"
check "$(has '^create_rc=OK$')" "ruleset created (create 13)"
check "$(has '^add1_rc=OK$')" "rule added /tmp"
check "$(has '^restrict_rc=OK$')" "domain bound via restrict"
check "$(has '^open_allowed=OK$')" "allowed open succeeded"
check "$(has '^open_denied=OK$')" "denied open failed (EACCES)"
check "$(has '^open_ctrl=OK$')" "control file exempt"
check "$([ "$(field "$F" created)" -ge 1 ] 2>/dev/null && echo 1 || echo 0)" \
      "created counter (created=$(field "$F" created))"
check "$([ "$(field "$F" restricted)" -ge 1 ] 2>/dev/null && echo 1 || echo 0)" \
      "restricted counter (restricted=$(field "$F" restricted))"
check "$([ "$(field "$F" denied)" -ge 1 ] 2>/dev/null && echo 1 || echo 0)" \
      "denied counter (denied=$(field "$F" denied))"

c_guest=$(grep -c '^GUEST_DONE$' "$TMP/serial.txt" || true)
c_rmmod=$(grep -c '^rmmod_rc=0$' "$TMP/serial.txt" || true)
c_gone=$(grep -c '^proc_gone$' "$TMP/serial.txt" || true)
c_mod=$(grep -c '^module_gone$' "$TMP/serial.txt" || true)
check "$([ "$c_guest" = 1 ] && [ "$c_rmmod" = 1 ] && [ "$c_gone" = 1 ] && [ "$c_mod" = 1 ] && echo 1 || echo 0)" \
      "guest done + rmmod clean (guest=$c_guest rmmod=$c_rmmod proc_gone=$c_gone module_gone=$c_mod)"

echo "log: $TMP/serial.log"
oops=$((grep -cE 'Internal error|BRK handler|Kernel panic|Unable to handle|Oops' "$TMP"/serial*.log 2>/dev/null || true) | awk -F: '{s+=$NF} END {print s+0}')
check "$([ "${oops:-0}" = 0 ] && echo 1 || echo 0)" "no oops/panic in the guest log (matches=$oops)"
[ "$fail" = 0 ] && echo "PASS landlock gate" || { echo "FAIL landlock gate"; exit 1; }
