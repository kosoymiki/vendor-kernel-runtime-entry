#!/usr/bin/env bash
# cachestat_mod 7.4-port gate: proves the ported filemap_cachestat() on the
# stock Image:
#   Q0  a 16 MiB ext4 file before any read: nr_cache=0
#   Q1  after `cat`: nr_cache=4096, nr_dirty=0, nr_writeback=0, nr_evicted=0
#   Q2  a freshly written 1-page file: nr_cache=1, nr_dirty=1
#   Q3  subrange [10, 10+5): nr_cache=5 (boundary clamping)
#   Q4-6 invalid queries return non-zero write rc: nr=0, missing path, nr>65536
#   Q7  pin the file (keeps the inode/mapping alive like an open fd), read it,
#       then fillmem under pressure: nr_evicted>0 (5.10 workingset shadows
#       left by the reclaimed file pages)
#   reset: 0 -> last_path=(none)
# Plus: insmod_rc=0, mount_rc=0, resolved symbols non-zero, no kernel fault.
#
# Env: KB_IMAGE, KB_KO, KB_MEM (256), BUSYBOX, QEMU, QEMU_TIMEOUT (420), TMPDIR
set -euo pipefail
KB_IMAGE=${KB_IMAGE:?}; KB_KO=${KB_KO:?}
KB_MEM=${KB_MEM:-256}
BUSYBOX=${BUSYBOX:-$HOME/ae-qemu-gate/bin/busybox}; QEMU=${QEMU:-qemu-system-aarch64}
HERE=$(cd "$(dirname "$0")" && pwd)

TMP=$(mktemp -d "${TMPDIR:-/tmp}/cachestat-gate.XXXXXX"); ROOT=$TMP/root
mkdir -p "$ROOT"/{bin,proc,sys,dev,tmp,module,mnt}
cp -f "$BUSYBOX" "$ROOT/bin/busybox"; chmod 755 "$ROOT/bin/busybox"
for a in sh mount insmod cat echo dmesg grep sleep mknod dd losetup kill sed; do
  ln -sf busybox "$ROOT/bin/$a"
done
cp -f "$KB_KO" "$ROOT/module/cachestat_mod.ko"

# 56M ext4 image with a 16M file (4096 pages) + ~30M free for the dirty test.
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
for x in 'null 1 3' 'zero 1 5' 'console 5 1' 'kmsg 1 11'; do set -- \$x; mknod /dev/\$1 c \$2 \$3 2>/dev/null; done
mknod /dev/loop0 b 7 0 2>/dev/null
echo "=== CACHESTAT ==="
insmod /module/cachestat_mod.ko; echo "insmod_rc=\$?"
losetup /dev/loop0 /disk.img; mount -t ext4 /dev/loop0 /mnt; echo "mount_rc=\$?"
cat /proc/cachestat_mod | grep -E "^(cachestat_mod|boundary|port|resolved|resolved2)"
echo "/mnt/big 0 4096" > /proc/cachestat_mod; echo "q0_rc=\$?"
grep -E "^(last_path|nr_cache)" /proc/cachestat_mod
cat /mnt/big > /dev/null
echo "/mnt/big 0 4096" > /proc/cachestat_mod; echo "q1_rc=\$?"
grep -E "^(last_path|nr_cache)" /proc/cachestat_mod
dd if=/dev/zero of=/mnt/dirty bs=4096 count=1 2>/dev/null; echo "dd_rc=\$?"
echo "/mnt/dirty 0 1" > /proc/cachestat_mod; echo "q2_rc=\$?"
grep -E "^(last_path|nr_cache)" /proc/cachestat_mod
echo "/mnt/big 10 5" > /proc/cachestat_mod; echo "q3_rc=\$?"
grep -E "^(last_path|nr_cache)" /proc/cachestat_mod
echo "/mnt/big 0 0" > /proc/cachestat_mod 2>/dev/null; echo "q4_rc=\$?"
echo "/nonexistent 0 4" > /proc/cachestat_mod 2>/dev/null; echo "q5_rc=\$?"
echo "/mnt/big 0 70000" > /proc/cachestat_mod 2>/dev/null; echo "q6_rc=\$?"
echo "pin /mnt/big" > /proc/cachestat_mod; echo "pin_rc=\$?"
cat /mnt/big > /dev/null
./fillmem 140 &
FP=\$!
i=0
while [ \$i -lt 20 ]; do
  kill -0 \$FP 2>/dev/null || break
  sleep 1
  i=\$((i+1))
done
kill \$FP 2>/dev/null; wait \$FP 2>/dev/null
echo "pressure_steps=\$i"
echo "/mnt/big 0 4096" > /proc/cachestat_mod; echo "q7_rc=\$?"
grep -E "^(last_path|nr_cache)" /proc/cachestat_mod
echo unpin > /proc/cachestat_mod; echo "unpin_rc=\$?"
echo 0 > /proc/cachestat_mod; echo "reset_rc=\$?"
grep -E "^(last_path|nr_cache)" /proc/cachestat_mod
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
grep -E "^(cachestat_mod |boundary:|port:|resolved|last_path=|nr_cache=|insmod_rc|mount_rc|dd_rc|q[0-9]_rc|pin_rc|unpin_rc|reset_rc|pressure_steps)" "$TMP/serial.log" | sed 's/^/  /'

python3 - "$TMP/serial.log" <<'PY'
import re, sys

log = open(sys.argv[1], errors='replace').read()
fail = []
def bad(msg):
    fail.append(msg); print("FAIL", msg)

if '=== DONE ===' not in log:
    bad("guest did not reach DONE")
m = re.search(r'(Oops|Unable to handle|Kernel panic|BUG: |Internal error)', log)
if m:
    bad(f"kernel fault: {m.group(1)}")

def rc(name):
    m = re.search(rf'^{name}=(\d+)$', log, re.M)
    return int(m.group(1)) if m else None

for name in ('insmod_rc', 'mount_rc', 'dd_rc', 'q0_rc', 'q1_rc', 'q2_rc', 'q3_rc',
             'pin_rc', 'q7_rc', 'unpin_rc', 'reset_rc'):
    v = rc(name)
    if v != 0:
        bad(f"{name}={v} (want 0)")
for name in ('q4_rc', 'q5_rc', 'q6_rc'):
    v = rc(name)
    if v is None or v == 0:
        bad(f"{name}={v} (want non-zero)")

# resolved symbol lines must carry non-zero addresses
for sym in ('filp_open', 'xas_find', 'xas_get_mark', 'mem_cgroup_from_id',
            'mem_cgroup_get_nr_swap_pages', 'contig_page_data'):
    m = re.search(rf'{sym}=(0x[0-9a-f]+)', log)
    if not m or int(m.group(1), 16) == 0:
        bad(f"unresolved symbol {sym}")

# per-query results: last_path/nr_cache lines in order
rows = re.findall(r'^last_path=(\S+) start=(\d+) nr=(\d+)\n'
                  r'nr_cache=(\d+) nr_dirty=(\d+) nr_writeback=(\d+) '
                  r'nr_evicted=(\d+) nr_recently_evicted=(\d+)$', log, re.M)
# the grep prints two lines per query; normalise by scanning sequentially
snap = []
lines = log.splitlines()
for i, ln in enumerate(lines):
    if ln.startswith('last_path=') and i + 1 < len(lines) and lines[i + 1].startswith('nr_cache='):
        path = ln.split()[0].split('=', 1)[1]
        st = int(re.search(r'start=(\d+)', ln).group(1))
        nr = int(re.search(r' nr=(\d+)', ln).group(1))
        kv = dict(x.split('=') for x in lines[i + 1].split())
        snap.append((path, st, nr, kv))
def want_path_line(idx, path_prefix, st, nr):
    if idx >= len(snap):
        bad(f"missing snapshot {idx}"); return None
    p, s, n, kv = snap[idx]
    if not p.startswith(path_prefix) or s != st or n != nr:
        bad(f"snapshot {idx}: got {p} {s} {n}, want {path_prefix}* {st} {nr}")
    return kv

kv = want_path_line(0, '/mnt/big', 0, 4096)
if kv and int(kv['nr_cache']) != 0: bad(f"Q0 nr_cache={kv['nr_cache']} want 0 (file not yet read)")
kv = want_path_line(1, '/mnt/big', 0, 4096)
if kv:
    if int(kv['nr_cache']) != 4096: bad(f"Q1 nr_cache={kv['nr_cache']} want 4096")
    if int(kv['nr_dirty']) != 0: bad(f"Q1 nr_dirty={kv['nr_dirty']} want 0")
    if int(kv['nr_writeback']) != 0: bad(f"Q1 nr_writeback={kv['nr_writeback']} want 0")
    if int(kv['nr_evicted']) != 0: bad(f"Q1 nr_evicted={kv['nr_evicted']} want 0")
kv = want_path_line(2, '/mnt/dirty', 0, 1)
if kv:
    if int(kv['nr_cache']) != 1: bad(f"Q2 nr_cache={kv['nr_cache']} want 1")
    if int(kv['nr_dirty']) < 1: bad(f"Q2 nr_dirty={kv['nr_dirty']} want >=1 (written page)")
kv = want_path_line(3, '/mnt/big', 10, 5)
if kv and int(kv['nr_cache']) != 5: bad(f"Q3 nr_cache={kv['nr_cache']} want 5 (subrange)")
kv = want_path_line(4, '/mnt/big', 0, 4096)
if kv:
    ev = int(kv['nr_evicted'])
    ca = int(kv['nr_cache'])
    if ev <= 0: bad(f"Q7 nr_evicted={ev} want >0 (shadows after pressure; nr_cache={ca})")
    if ev + ca > 4096: bad(f"Q7 nr_evicted({ev}) + nr_cache({ca}) > 4096")
    if int(kv['nr_recently_evicted']) > ev:
        bad(f"Q7 nr_recently_evicted={kv['nr_recently_evicted']} > nr_evicted={ev}")
    print(f"Q7: nr_cache={ca} nr_evicted={ev} nr_recently_evicted={kv['nr_recently_evicted']}")
kv = want_path_line(5, '(none)', 0, 0)

if fail:
    print(f"FAIL cachestat gate ({len(fail)} failures)")
    sys.exit(1)
print("PASS cachestat gate (7.4 filemap_cachestat port)")
PY
RC=$?
echo "GATE_RC=$RC"
exit "$RC"
