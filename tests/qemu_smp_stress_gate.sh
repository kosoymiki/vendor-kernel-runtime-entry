#!/usr/bin/env bash
# qemu_smp_stress_gate.sh — SMP QEMU gate with real concurrent stress.
#
# Why this exists: the 2025-12-21 device freezes were all in code paths that a
# 1-CPU "insmod + cat /proc" gate never executes (handlers under the rq lock,
# SMP text patching, return-value hooks). This gate boots the vendor Image on
# 4 vCPUs (MTTCG), loads the module, applies optional setup writes, then runs
# a forked mmap/munmap/open/sched_yield stressor plus busy sh loops for a few
# seconds, reads the proc surface again, unloads the module, and fails on any
# crash signature after the READY marker.
#
# Env: KB_IMAGE KB_KO KB_MODULE_NAME KB_PROC
#      KB_INSMOD_ARGS (optional)  KB_SETUP_CMDS (optional, newline separated)
#      KB_STRESS_SECS (default 5) KB_BURN (default 1: 2 busy sh loops)
#      KB_EXPECT (optional substring; must match /proc/<KB_PROC> AFTER)
#      KB_TIMEOUT (default 240)   KB_QEMU (default qemu-system-aarch64)
set -euo pipefail
: "${KB_IMAGE:?}"; : "${KB_KO:?}"; : "${KB_MODULE_NAME:?}"; : "${KB_PROC:?}"
KB_INSMOD_ARGS=${KB_INSMOD_ARGS:-}
KB_SETUP_CMDS=${KB_SETUP_CMDS:-}
KB_STRESS_SECS=${KB_STRESS_SECS:-5}
KB_BURN=${KB_BURN:-1}
KB_EXPECT=${KB_EXPECT:-}
KB_EXPECT_RE=${KB_EXPECT_RE:-}
KB_EXPECT_RE2=${KB_EXPECT_RE2:-}
KB_TIMEOUT=${KB_TIMEOUT:-240}
BUSYBOX=${BUSYBOX:-$HOME/ae-qemu-gate/bin/busybox}
QEMU=${KB_QEMU:-qemu-system-aarch64}
STRESS_C=${STRESS_C:-$(cd "$(dirname "$0")" && pwd)/stress_guest.c}

TMP=$(mktemp -d "${TMPDIR:-/tmp}/kb-smp.XXXXXX"); ROOT=$TMP/root
mkdir -p "$ROOT"/{bin,proc,sys,dev,tmp,module}
cp -f "$BUSYBOX" "$ROOT/bin/busybox"; chmod 755 "$ROOT/bin/busybox"
for a in sh mount insmod rmmod cat echo dmesg grep sleep poweroff mknod ls; do ln -sf busybox "$ROOT/bin/$a"; done
clang --target=aarch64-linux-gnu -nostdlib -static -fno-stack-protector -fno-builtin -ffreestanding -O2 \
	-o "$ROOT/bin/stress" "$STRESS_C" >/dev/null 2>&1
cp -f "$KB_KO" "$ROOT/module/$KB_MODULE_NAME.ko"
SETUP_BLOCK=""
if [ -n "$KB_SETUP_CMDS" ]; then
	SETUP_BLOCK="$KB_SETUP_CMDS"
fi
cat > "$ROOT/init" <<INIT
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t tmpfs tmpfs /tmp
for x in 'null 1 3' 'zero 1 5' 'console 5 1' 'kmsg 1 11'; do set -- \$x; mknod /dev/\$1 c \$2 \$3 2>/dev/null; done
echo "=== READY ==="
insmod /module/$KB_MODULE_NAME.ko $KB_INSMOD_ARGS; echo "insmod_rc=\$?"
cat /proc/modules | grep '$KB_MODULE_NAME' || true
echo "=== BEFORE ==="
cat /proc/$KB_PROC 2>&1 || true
$SETUP_BLOCK
echo "=== SETUP DONE ==="
/bin/stress $KB_STRESS_SECS &
SPID=\$!
if [ "$KB_BURN" = "1" ]; then
  sh -c 'while :; do :; done' &
  sh -c 'while :; do cat /proc/loadavg >/dev/null; done' &
fi
wait \$SPID 2>/dev/null || true
sleep 1
echo "=== AFTER ==="
cat /proc/$KB_PROC 2>&1 || true
if [ -n "$KB_EXPECT" ]; then
  if cat /proc/$KB_PROC 2>/dev/null | grep -q "$KB_EXPECT"; then echo "EXPECT_OK"; else echo "EXPECT_FAIL"; fi
fi
rmmod $KB_MODULE_NAME; echo "rmmod_rc=\$?"
echo "=== SMP_STRESS_DONE ==="
poweroff -f
INIT
chmod 755 "$ROOT/init"
( cd "$ROOT" && find . -print0 | cpio --null -o -H newc 2>/dev/null | gzip -1 > "$TMP/initramfs.cpio.gz" )
set +e
timeout "$KB_TIMEOUT" "$QEMU" -M virt -cpu cortex-a72 -smp 4 -m 768 -accel tcg,thread=multi \
  -kernel "$KB_IMAGE" -initrd "$TMP/initramfs.cpio.gz" \
  -append "console=ttyAMA0 nokaslr rdinit=/init panic=-1 loglevel=7 maxcpus=4" -nographic -no-reboot \
  > "$TMP/serial.log" 2>&1
QRC=$?
set -e
echo "qemu_rc=$QRC log=$TMP/serial.log"
# Only inspect the log from the READY marker onward (module runtime window).
awk '/=== READY ===/{f=1} f{print} /=== SMP_STRESS_DONE ===/{exit}' "$TMP/serial.log" > "$TMP/runtime.log"
sed -n '/=== BEFORE ===/,$p' "$TMP/runtime.log" | head -25
FAIL=0
grep -q "insmod_rc=0" "$TMP/runtime.log" || { echo "FAIL insmod"; FAIL=1; }
grep -q "SMP_STRESS_DONE" "$TMP/runtime.log" || { echo "FAIL stress did not finish"; FAIL=1; }
grep -q "rmmod_rc=0" "$TMP/runtime.log" || { echo "FAIL rmmod"; FAIL=1; }
if [ -n "$KB_EXPECT" ]; then
  grep -q "EXPECT_OK" "$TMP/runtime.log" || { echo "FAIL expect $KB_EXPECT"; FAIL=1; }
fi
if [ -n "$KB_EXPECT_RE" ]; then
  grep -qE "$KB_EXPECT_RE" "$TMP/runtime.log" || { echo "FAIL expect_re $KB_EXPECT_RE"; FAIL=1; }
fi
if [ -n "$KB_EXPECT_RE2" ]; then
  grep -qE "$KB_EXPECT_RE2" "$TMP/runtime.log" || { echo "FAIL expect_re2 $KB_EXPECT_RE2"; FAIL=1; }
fi
CRASH=$(grep -a -nE "Kernel panic|Bad mode|Unable to handle|Internal error|Oops|BUG:|WARNING:|Call trace|soft lockup|hard LOCKUP|KASAN|UBSAN|hung_task|INFO: task .*blocked|watchdog: BUG|deadlock" "$TMP/runtime.log" | head -5 || true)
if [ -n "$CRASH" ]; then echo "FAIL crash signature:"; echo "$CRASH"; FAIL=1; fi
if [ "$FAIL" = "0" ]; then echo "PASS qemu smp stress gate"; else echo "FAIL qemu smp stress gate"; exit 1; fi
