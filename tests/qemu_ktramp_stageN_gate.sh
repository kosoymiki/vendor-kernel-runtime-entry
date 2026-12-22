#!/usr/bin/env bash
# ktramp Stage N gate (M5 semantic port): the 7.4 lru_gen generation clock
# (should_run_aging / inc_max_seq / inc_min_seq window) fed from the reclaim
# hooks, the generation-distance refault recency test (lru_gen_test_recent)
# and the timestamps-based min_ttl reclaimability check.
#
# One boot, three phases:
#   A  mode 4 (min_ttl 0) under pressure + real refaults: sem state init'd,
#      the clock advanced (aged>0, max_seq>=4), the MAX_NR_GENS window holds
#      (seqmax - seqmin <= 3 for anon and file), and refault tokens were
#      classified recent/stale.
#   B  min_ttl raised to 60 s and mode 4 re-armed: every generation is younger
#      than the floor, so the ttl deferral (sem ttl_defer) and branch 12 grow
#      and the window invariant still holds.
#   C  restore + unload: patch off, rmmod, /proc and module gone.
#
# Env: KB_IMAGE, KB_KO (required), KB_MEM (512), BUSYBOX, QEMU, CC.
set -euo pipefail
KB_IMAGE=${KB_IMAGE:?}; KB_KO=${KB_KO:?}
KB_MEM=${KB_MEM:-512}
CC=${CC:-clang}
BUSYBOX=${BUSYBOX:-$HOME/ae-qemu-gate/bin/busybox}; QEMU=${QEMU:-qemu-system-aarch64}
HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/ktramp-stagen.XXXXXX")

truncate -s 40M "$TMP/disk.img"
mke2fs -t ext4 -F -q -b 4096 "$TMP/disk.img" >/dev/null 2>&1
truncate -s 32M "$TMP/bigfile"
debugfs -w -R "write $TMP/bigfile big" "$TMP/disk.img" >/dev/null 2>&1

"$CC" -O2 -static -nostdlib -fno-stack-protector -ffreestanding \
      -Wl,-e,_start -o "$TMP/fillmem" "$HERE/fillmem.c"
"$CC" -O2 -static -nostdlib -fno-stack-protector -ffreestanding \
      -Wl,-e,_start -o "$TMP/faultout" "$HERE/faultout.c"
chmod 755 "$TMP/fillmem" "$TMP/faultout"

ROOT=$TMP/root
mkdir -p "$ROOT"/{bin,proc,sys,dev,tmp,module,mnt}
cp -f "$BUSYBOX" "$ROOT/bin/busybox"; chmod 755 "$ROOT/bin/busybox"
for a in sh mount insmod rmmod cat echo dmesg grep sleep mknod dd mkdir sync losetup sed tail; do
	ln -sf busybox "$ROOT/bin/$a"
done
cp -f "$KB_KO" "$ROOT/module/ktramp.ko"
cp -f "$TMP/disk.img" "$ROOT/disk.img"
cp -f "$TMP/fillmem" "$ROOT/fillmem"; chmod 755 "$ROOT/fillmem"
cp -f "$TMP/faultout" "$ROOT/faultout"; chmod 755 "$ROOT/faultout"
cat > "$ROOT/init" <<'INIT'
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t tmpfs tmpfs /tmp
for x in 'null 1 3' 'zero 1 5' 'console 5 1' 'kmsg 1 11'; do set -- $x; mknod /dev/$1 c $2 $3 2>/dev/null; done
mknod /dev/loop0 b 7 0 2>/dev/null
echo "=== KTRAMP stageN ==="
insmod /module/ktramp.ko allow_patch=1; echo "insmod_rc=$?"
losetup /dev/loop0 /disk.img; echo "loop_rc=$?"
mount -t ext4 /dev/loop0 /mnt; echo "mount_rc=$?"
cat /mnt/big > /dev/null
echo m0 > /proc/ktramp; echo "minttl0_rc=$?"
echo 4 > /proc/ktramp; echo "mode_rc=$?"
./faultout /mnt/big 0 128; echo "faultout_rc=$?"
./fillmem 345 &
i=0
while [ $i -lt 200 ]; do
  C=$(cat /proc/ktramp | sed -n 's/.*nr_calls=\([0-9]*\).*/\1/p')
  [ "${C:-0}" -ge 20 ] && break
  sleep 1; i=$((i+1))
done
echo "poll=$i nr_calls=${C:-0}"
echo "=== A ==="
cat /proc/ktramp | sed 's/^/A /'
echo "=== B ==="
echo m60000 > /proc/ktramp; echo "minttl_rc=$?"
echo 4 > /proc/ktramp; echo "mode4b_rc=$?"
./fillmem 120 &
sleep 25
cat /proc/ktramp | sed 's/^/B /'
echo "=== C ==="
echo 0 > /proc/ktramp; echo "restore_rc=$?"
cat /proc/ktramp | sed 's/^/C /'
rmmod ktramp; echo "rmmod_rc=$?"
[ -f /proc/ktramp ] && echo proc_still_present || echo proc_gone
grep -q '^ktramp ' /proc/modules && echo module_still_loaded || echo module_gone
echo "=== DONE ==="
while true; do sleep 5; done
INIT
chmod 755 "$ROOT/init"
( cd "$ROOT" && find . -print0 | cpio --null -o -H newc 2>/dev/null | gzip -1 > "$TMP/initramfs.cpio.gz" )
timeout 600 "$QEMU" -M virt -cpu cortex-a72 -smp "${KB_SMP:-1}" -m "$KB_MEM" \
	-accel tcg,thread=${KB_TCG_THREADS:-single} -kernel "$KB_IMAGE" \
	-initrd "$TMP/initramfs.cpio.gz" \
	-append "console=ttyAMA0 ${KB_EXTRA_APPEND:-panic_on_oops=1} rdinit=/init panic=-1 loglevel=7 ${KB_CPU_APPEND:-}" \
	-nographic -no-reboot > "$TMP/serial.log" 2>&1 || true

tr -d '\r' < "$TMP/serial.log" > "$TMP/serial.txt"
A=$(grep '^A ktramp ' "$TMP/serial.txt" | tail -1)
B=$(grep '^B ktramp ' "$TMP/serial.txt" | tail -1)
C=$(grep '^C ktramp ' "$TMP/serial.txt" | tail -1)
field() { # section-value field
	echo "$1" | sed -n 's/.*'"$2"'=\([^ ]*\).*/\1/p' | head -1
}
sem_at() { # section-value index (1-based over sem=inits,aged,recent,stale,ttl_defer)
	echo "$1" | sed -n 's/.* sem=\([0-9,]*\).*/\1/p' | cut -d, -f"$2"
}
branch_at() { # section-value index
	echo "$1" | sed -n 's/.* branch=\([0-9,]*\).*/\1/p' | cut -d, -f"$2"
}
seqmin() { # section-value 1=anon,2=file
	echo "$1" | sed -n 's/.* seqmin=\([0-9]*\)\/\([0-9]*\).*/\1 \2/p' | awk -v k="$2" '{print $k}'
}
fail=0
check() { if [ "$1" = 1 ]; then echo "PASS $2"; else echo "FAIL $2"; fail=1; fi }

echo "COUNTERS A: $A"
echo "COUNTERS B: $B"
echo "COUNTERS C: $C"

a_pol=$(field "$A" policy); a_calls=$(field "$A" nr_calls)
a_init=$(sem_at "$A" 1); a_aged=$(sem_at "$A" 2)
a_rec=$(sem_at "$A" 3); a_stale=$(sem_at "$A" 4)
a_max=$(field "$A" seqmax); a_mina=$(seqmin "$A" 1); a_minf=$(seqmin "$A" 2)
a_b12=$(branch_at "$A" 12)

check "$(grep -qc '^insmod_rc=0$' "$TMP/serial.txt" >/dev/null && grep -qc '^mode_rc=0$' "$TMP/serial.txt" >/dev/null && echo 1 || echo 0)" \
      "A: insmod + mode 4 armed (rc=0)"
check "$([ "$a_pol" = 1 ] && [ "${a_calls:-0}" -gt 0 ] && echo 1 || echo 0)" "A: mode4 policy=1 nr_calls=$a_calls"
check "$([ "${a_init:-0}" -gt 0 ] && echo 1 || echo 0)" "A: sem state initialised (sem init=$a_init)"
check "$([ "${a_aged:-0}" -gt 0 ] && [ "${a_max:-0}" -ge 4 ] && echo 1 || echo 0)" \
      "A: 7.4 clock advanced (aged=$a_aged seqmax=$a_max)"
check "$([ $(( ${a_max:-0} - ${a_mina:-0} )) -le 3 ] && [ $(( ${a_max:-0} - ${a_minf:-0} )) -le 3 ] && echo 1 || echo 0)" \
      "A: MAX_NR_GENS window holds (max=$a_max mina=$a_mina minf=$a_minf)"
check "$([ $(( ${a_rec:-0} + ${a_stale:-0} )) -gt 0 ] && echo 1 || echo 0)" \
      "A: refault tokens classified (recent=$a_rec stale=$a_stale)"

b_minttl=$(field "$B" minttl); b_defer=$(sem_at "$B" 5); b_b12=$(branch_at "$B" 12)
b_max=$(field "$B" seqmax); b_mina=$(seqmin "$B" 1); b_minf=$(seqmin "$B" 2)
check "$([ "${b_minttl:-0}" = 60000 ] && echo 1 || echo 0)" \
      "B: min_ttl floor set to ${b_minttl}ms"
check "$([ "${b_defer:-0}" -gt 0 ] && echo 1 || echo 0)" "B: 7.4 min_ttl deferral fired (sem ttl_defer=$b_defer)"
check "$([ "${b_b12:-0}" -gt "${a_b12:-0}" ] && echo 1 || echo 0)" "B: branch 12 grew ($a_b12 -> $b_b12)"
check "$([ $(( ${b_max:-0} - ${b_mina:-0} )) -le 3 ] && [ $(( ${b_max:-0} - ${b_minf:-0} )) -le 3 ] && echo 1 || echo 0)" \
      "B: window invariant holds (max=$b_max mina=$b_mina minf=$b_minf)"

c_patched=$(field "$C" patched)
c_restore=$(grep -c '^restore_rc=0$' "$TMP/serial.txt" || true)
c_rmmod=$(grep -c '^rmmod_rc=0$' "$TMP/serial.txt" || true)
c_proc=$(grep -c '^proc_gone$' "$TMP/serial.txt" || true)
c_mod=$(grep -c '^module_gone$' "$TMP/serial.txt" || true)
check "$([ "$c_patched" = 0 ] && [ "$c_restore" = 1 ] && [ "$c_rmmod" = 1 ] && [ "$c_proc" = 1 ] && [ "$c_mod" = 1 ] && echo 1 || echo 0)" \
      "C: restore+unload patched=$c_patched restore=$c_restore rmmod=$c_rmmod proc_gone=$c_proc module_gone=$c_mod"

echo "log: $TMP/serial.log"
oops=$((grep -cE 'Internal error|BRK handler|Kernel panic|Unable to handle|Oops' "$TMP"/serial*.log 2>/dev/null || true) | awk -F: '{s+=$NF} END {print s+0}')
check "$([ "${oops:-0}" = 0 ] && echo 1 || echo 0)" "no oops/panic in the guest log (matches=$oops)"
[ "$fail" = 0 ] && echo "PASS ktramp Stage N gate" || { echo "FAIL ktramp Stage N gate"; exit 1; }
