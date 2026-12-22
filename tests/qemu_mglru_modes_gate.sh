#!/usr/bin/env bash
# MGLRU probe policy-modes gate: proves every /proc/mglru_probe mode on the
# stock Image, in one boot, with swap enabled so anon scan targets are non-zero
# (a swapless guest forces scan_balance=SCAN_FILE and nr[0..1] stay 0).
# Mode 1 (anon-light) runs with drop_caches: an empty inactive-file LRU clears
# cache_trim_mode so get_scan_count takes the SCAN_FRACT path with anon targets > 0.
# Guest RAM is 256 MiB: the initramfs holds disk.img in ramfs, so the image
# is kept small (56M) and fillmem 140 MiB touches past the watermark within
# seconds under TCG single-CPU (430 MiB at 512 MiB RAM was slower than the
# poll window). 16M of it is the evictable ext4 file the reclaim scans.
#
# Each mode gets a fresh round: the 32 MiB ext4 file is re-read (page cache +
# mark_page_accessed -> generation clock), then fillmem allocates 300 MiB of
# anonymous memory (unreclaimable without pressure) while the gate polls the
# compact "sum" line of /proc/mglru_probe.
#
# Asserted invariants (from the sum line: bef/aft = nr[0..3] before/after the
# get_scan_count return, ch/ph = policy changed/hits, t0..t2 = age tiers,
# z = priority-zero count, gen/acc = generation clock, trk/yng/ratio = table):
#   mode 0  aft == bef, policy counters do not move, hooks counted
#   mode 1  aft[0..1] == bef[0..1]/2, aft[2..3] == bef[2..3]; some sample anon > 0
#   mode 2  aft[2..3] == bef[2..3]/2, aft[0..1] == bef[0..1]; some sample file > 0
#   mode 3  aft[i] == min(bef[i] + bef[i]/2, 256); some sample bef > 0
#   mode 4  aft == bef; acc>=256, gen>=2, trk/yng/ratio>0, ratio==yng*100/trk;
#           priority decisions counted (ph, t0+t1+t2, ch increase)
#   mode 5  aft == bef; ph, ch, z increase (priority 12 -> 0)
#
# Env: KB_IMAGE, KB_KO, KB_MEM (512), BUSYBOX, QEMU, QEMU_TIMEOUT, TMPDIR
set -euo pipefail
KB_IMAGE=${KB_IMAGE:?}; KB_KO=${KB_KO:?}
KB_MEM=${KB_MEM:-256}
BUSYBOX=${BUSYBOX:-$HOME/ae-qemu-gate/bin/busybox}; QEMU=${QEMU:-qemu-system-aarch64}
HERE=$(cd "$(dirname "$0")" && pwd)

TMP=$(mktemp -d "${TMPDIR:-/tmp}/mglru-modes.XXXXXX"); ROOT=$TMP/root
mkdir -p "$ROOT"/{bin,proc,sys,dev,tmp,module,mnt}
cp -f "$BUSYBOX" "$ROOT/bin/busybox"; chmod 755 "$ROOT/bin/busybox"
for a in sh mount insmod cat echo dmesg grep sleep mknod dd mkswap swapon kill losetup sed; do
  ln -sf busybox "$ROOT/bin/$a"
done
cp -f "$KB_KO" "$ROOT/module/mglru_probe.ko"

# 56M ext4 image: 16M evictable file + ~30M free for the 24M swap file.
truncate -s 56M "$TMP/disk.img"
mke2fs -t ext4 -F -q -b 4096 "$TMP/disk.img" >/dev/null 2>&1
truncate -s 16M "$TMP/bigfile"
debugfs -w -R "write $TMP/bigfile big" "$TMP/disk.img" >/dev/null 2>&1
cp -f "$TMP/disk.img" "$ROOT/disk.img"

CC=${CC:-clang}
"$CC" -O2 -static -nostdlib -fno-stack-protector -ffreestanding \
      -Wl,-e,_start -o "$ROOT/fillmem" "$HERE/fillmem.c"
chmod 755 "$ROOT/fillmem"

cat > "$ROOT/init" <<INIT
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t tmpfs tmpfs /tmp
for x in 'null 1 3' 'zero 1 5' 'console 5 1' 'kmsg 1 11' 'urandom 1 9'; do set -- \$x; mknod /dev/\$1 c \$2 \$3 2>/dev/null; done
mknod /dev/loop0 b 7 0 2>/dev/null
echo "=== MGLRU MODES ==="
insmod /module/mglru_probe.ko; echo "insmod_rc=\$?"
losetup /dev/loop0 /disk.img; mount -t ext4 /dev/loop0 /mnt; echo "mount_rc=\$?"
dd if=/dev/zero of=/mnt/swap bs=4096 count=6144 2>/dev/null; echo "dd_rc=\$?"
mkswap /mnt/swap >/dev/null 2>&1; echo "mkswap_rc=\$?"
swapon /mnt/swap; echo "swapon_rc=\$?"
grep -E "SwapTotal" /proc/meminfo
run_mode() {
  m=\$1
  echo "=== MODE \$m BEGIN ==="
  echo \$m > /proc/mglru_probe; echo "mode_\${m}_rc=\$?"
  grep '^sum' /proc/mglru_probe | sed 's/^/BASE /'
  if [ \$m = 1 ]; then
    echo 3 > /proc/sys/vm/drop_caches
  else
    cat /mnt/big > /dev/null
  fi
  ./fillmem 140 &
  FP=\$!
  i=0
  while [ \$i -lt 30 ]; do
    grep '^sum' /proc/mglru_probe
    kill -0 \$FP 2>/dev/null || break
    sleep 1
    i=\$((i+1))
  done
  kill \$FP 2>/dev/null; wait \$FP 2>/dev/null
  echo "samples=\$i"
  echo "=== MODE \$m END ==="
  sleep 1
}
run_mode 0
run_mode 1
run_mode 2
run_mode 3
run_mode 4
run_mode 5
echo 0 > /proc/mglru_probe; echo "off_rc=\$?"
grep '^sum' /proc/mglru_probe | sed 's/^/FINAL /'
echo "=== DONE ==="
exec sleep 3600
INIT
chmod 755 "$ROOT/init"
( cd "$ROOT" && find . -print0 | cpio --null -o -H newc 2>/dev/null | gzip -1 > "$TMP/initramfs.cpio.gz" )

"$QEMU" -M virt -cpu cortex-a72 -smp 1 -m "$KB_MEM" -accel tcg,thread=single \
  -kernel "$KB_IMAGE" -initrd "$TMP/initramfs.cpio.gz" \
  -append "console=ttyAMA0 nokaslr rdinit=/init panic=-1 loglevel=7 maxcpus=1" \
  -nographic -no-reboot > "$TMP/serial.log" 2>&1 &
QPID=$!
DONE=0
for _ in $(seq 1 "${QEMU_TIMEOUT:-420}"); do
  if grep -q "=== DONE ===" "$TMP/serial.log" 2>/dev/null; then DONE=1; break; fi
  kill -0 "$QPID" 2>/dev/null || break
  sleep 1
done
kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true

echo "qemu_done=$DONE log=$TMP/serial.log"
grep -E "^(insmod_rc|mount_rc|dd_rc|mkswap_rc|swapon_rc|SwapTotal|mode_[0-9]_rc|off_rc|samples)=" "$TMP/serial.log" || true

python3 - "$TMP/serial.log" <<'PY'
import re, sys

log = open(sys.argv[1], errors='replace').read()
fault = re.search(r'(Oops|Unable to handle|Kernel panic|BUG: |Call trace)', log)
fail = []
def bad(msg):
    fail.append(msg); print("FAIL", msg)

for line in log.splitlines():
    if line in ('insmod_rc=0', 'mount_rc=0', 'dd_rc=0', 'mkswap_rc=0', 'swapon_rc=0', 'off_rc=0'):
        continue
    m = re.match(r'^(insmod_rc|mount_rc|dd_rc|mkswap_rc|swapon_rc|mode_[0-9]_rc|off_rc)=(\d+)$', line)
    if m and m.group(2) != '0':
        bad(f"{m.group(1)}={m.group(2)}")
if '=== DONE ===' not in log:
    bad("guest did not reach DONE")
if fault:
    bad(f"kernel fault: {fault.group(1)}")

def parse_sum(line):
    d = {}
    for tok in line.split()[1:]:
        if '=' in tok:
            k, v = tok.split('=', 1)
            d[k] = v
    out = {'mode': int(d['mode'])}
    for k in ('bef', 'aft'):
        out[k] = [int(x) for x in d[k].split(',')]
    for k in ('ch', 'ph', 'gt0', 'z', 't0', 't1', 't2', 'gen', 'acc', 'trk', 'yng',
              'ratio', 'gsc', 'sn', 'sm'):
        out[k] = int(d[k])
    return out

sections = {}
cur = None
base = {}
samples = {}
final = None
for line in log.splitlines():
    s = line.strip()
    m = re.match(r'^=== MODE (\d) BEGIN ===$', s)
    if m:
        cur = int(m.group(1)); samples[cur] = []; base.pop(cur, None); continue
    if re.match(r'^=== MODE (\d) END ===$', s):
        cur = None; continue
    if s.startswith('BASE '):
        if cur is not None:
            base[cur] = parse_sum(s[5:])
        continue
    if s.startswith('FINAL '):
        final = parse_sum(s[6:]); continue
    if s.startswith('sum ') and cur is not None:
        samples[cur].append(parse_sum(s))

def expect(mode, b, a):
    b = list(b)
    if mode == 1:
        return [b[0] // 2, b[1] // 2, b[2], b[3]]
    if mode == 2:
        return [b[0], b[1], b[2] // 2, b[3] // 2]
    if mode == 3:
        return [min(v + v // 2, 256) if v else 0 for v in b]
    return b

for mode in range(6):
    ss = samples.get(mode, [])
    mine = [s for s in ss if s['sm'] == mode]
    if not ss or mode not in base:
        bad(f"mode {mode}: no samples/base"); continue
    b0 = base[mode]
    if not mine:
        bad(f"mode {mode}: no get_scan_count snapshot recorded while in this mode")
        mine = ss
    for s in ss:
        if s['mode'] != mode:
            bad(f"mode {mode}: sample reports mode {s['mode']}"); break
    if mode in (0, 4, 5):
        for s in mine:
            if s['bef'] != s['aft']:
                bad(f"mode {mode}: nr[] modified {s['bef']} -> {s['aft']}"); break
    else:
        for s in mine:
            if s['aft'] != expect(mode, s['bef'], s['aft']):
                bad(f"mode {mode}: aft {s['aft']} != expected {expect(mode, s['bef'], s['aft'])} for bef {s['bef']}"); break

    if mode == 0:
        if ss[-1]['ph'] != b0['ph']:
            bad(f"mode 0: policy hits moved {b0['ph']} -> {ss[-1]['ph']}")
        if ss[-1]['ch'] != b0['ch']:
            bad(f"mode 0: policy changed moved {b0['ch']} -> {ss[-1]['ch']}")
        if ss[-1]['gsc'] <= 0 or ss[-1]['sn'] <= 0:
            bad("mode 0: hooks not counted")
    elif mode == 1:
        if not any(s['bef'][0] + s['bef'][1] > 0 for s in mine):
            bad("mode 1: no sample with anon target > 0 (swap not exercised)")
        if ss[-1]['ch'] <= b0['ch']:
            bad(f"mode 1: changed did not increase ({b0['ch']} -> {ss[-1]['ch']})")
    elif mode == 2:
        if not any(s['bef'][2] + s['bef'][3] > 0 for s in mine):
            bad("mode 2: no sample with file target > 0")
        if ss[-1]['ch'] <= b0['ch']:
            bad(f"mode 2: changed did not increase ({b0['ch']} -> {ss[-1]['ch']})")
    elif mode == 3:
        if not any(max(s['bef']) > 0 for s in mine):
            bad("mode 3: no sample with a non-zero target")
        if ss[-1]['ch'] <= b0['ch']:
            bad(f"mode 3: changed did not increase ({b0['ch']} -> {ss[-1]['ch']})")
    elif mode == 4:
        ok = [s for s in mine if s['acc'] >= 256 and s['gen'] >= 2 and s['trk'] > 0
              and s['yng'] > 0 and s['ratio'] > 0
              and s['ratio'] == s['yng'] * 100 // s['trk']]
        if not ok:
            last = ss[-1]
            bad(f"mode 4: no valid generation sample (acc={last['acc']} gen={last['gen']} "
                f"trk={last['trk']} yng={last['yng']} ratio={last['ratio']})")
        if ss[-1]['ph'] <= b0['ph']:
            bad(f"mode 4: policy hits did not increase ({b0['ph']} -> {ss[-1]['ph']})")
        if ss[-1]['ch'] <= b0['ch']:
            bad(f"mode 4: priority changed did not increase ({b0['ch']} -> {ss[-1]['ch']})")
        tiers = lambda s: s['t0'] + s['t1'] + s['t2']
        if tiers(ss[-1]) <= tiers(b0):
            bad(f"mode 4: tier counters did not increase ({tiers(b0)} -> {tiers(ss[-1])})")
    elif mode == 5:
        if ss[-1]['ph'] <= b0['ph']:
            bad(f"mode 5: policy hits did not increase ({b0['ph']} -> {ss[-1]['ph']})")
        if ss[-1]['ch'] <= b0['ch']:
            bad(f"mode 5: priority changed did not increase ({b0['ch']} -> {ss[-1]['ch']})")
        if ss[-1]['z'] <= b0['z']:
            bad(f"mode 5: zero counter did not increase ({b0['z']} -> {ss[-1]['z']})")
    last = mine[-1]
    print(f"mode {mode}: samples={len(ss)} inmode={len(mine)} last=bef {last['bef']} aft {last['aft']} "
          f"ch={ss[-1]['ch']} ph={ss[-1]['ph']} z={ss[-1]['z']} "
          f"t={ss[-1]['t0']}/{ss[-1]['t1']}/{ss[-1]['t2']} gen={ss[-1]['gen']} "
          f"trk={last['trk']} yng={last['yng']} ratio={last['ratio']}")

if final is None or final['mode'] != 0:
    bad(f"final state is not mode 0: {final}")
else:
    print(f"final: mode={final['mode']}")

if fail:
    print(f"FAIL mglru modes gate ({len(fail)} failures)")
    sys.exit(1)
print("PASS mglru modes gate (modes 0..5)")
PY
RC=$?
echo "GATE_RC=$RC"
exit "$RC"
