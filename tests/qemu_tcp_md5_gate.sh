#!/usr/bin/env bash
# tcp_md5 gate: proves the own RFC 2385 TCP MD5SIG backport (CONFIG_TCP_MD5SIG=n)
# on the stock Image, loopback-only, single vCPU (allow_patch=1, allow_smp=0):
#   enable   -> 8 prologue trampolines patched (tx/rx/synack/reset/ack/...)
#   plain    -> module active, no keys: normal TCP still works (ported option
#               builders produce valid headers)
#   ok       -> server key (port 47474) + wildcard client key: handshake + data
#               complete, tx_signed>0, rx_ok>0
#   badkey   -> client signs with a different key: server drops (connected=0,
#               rx_bad increases)
#   nomd5    -> client unsigned, server keyed: drop (connected=0, rx_missing)
#   unexpected -> client bound 127.0.0.2 signs with a key that does not match
#               the server side: MD5 without matching key -> drop
#               (connected=0, rx_unexpected)
#   disable  -> hooks restored, keys flushed, plain TCP works again and no
#               further signing happens (counters frozen)
#
# Env: KB_IMAGE, KB_KO, KB_MEM (256), BUSYBOX, QEMU, QEMU_TIMEOUT (300), TMPDIR
set -euo pipefail
KB_IMAGE=${KB_IMAGE:?}; KB_KO=${KB_KO:?}
KB_MEM=${KB_MEM:-256}
BUSYBOX=${BUSYBOX:-$HOME/ae-qemu-gate/bin/busybox}; QEMU=${QEMU:-qemu-system-aarch64}
HERE=$(cd "$(dirname "$0")" && pwd)

TMP=$(mktemp -d "${TMPDIR:-/tmp}/tcp-md5-gate.XXXXXX"); ROOT=$TMP/root
mkdir -p "$ROOT"/{bin,proc,sys,dev,tmp,module}
cp -f "$BUSYBOX" "$ROOT/bin/busybox"; chmod 755 "$ROOT/bin/busybox"
for a in sh mount insmod cat echo dmesg grep sleep mknod ifconfig; do
  ln -sf busybox "$ROOT/bin/$a"
done
cp -f "$KB_KO" "$ROOT/module/tcp_md5.ko"

CC=${CC:-clang}
"$CC" -O2 -static -nostdlib -fno-stack-protector -ffreestanding \
      -Wl,-e,_start -o "$ROOT/tcp_md5_guest" "$HERE/tcp_md5_guest.c"
chmod 755 "$ROOT/tcp_md5_guest"

cat > "$ROOT/init" <<INIT
#!/bin/sh
export PATH=/bin
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t tmpfs tmpfs /tmp
for x in 'null 1 3' 'zero 1 5' 'console 5 1' 'kmsg 1 11'; do set -- \$x; mknod /dev/\$1 c \$2 \$3 2>/dev/null; done
ifconfig lo up; echo "lo_rc=\$?"
echo "=== TCP_MD5 ==="
insmod /module/tcp_md5.ko allow_patch=1; echo "insmod_rc=\$?"
grep -E "^(tcp_md5 |counters:)" /proc/tcp_md5
echo enable > /proc/tcp_md5; echo "enable_rc=\$?"
grep -E "^(tcp_md5 |hook )" /proc/tcp_md5
echo "=== case plain-active ==="
./tcp_md5_guest plain; echo "plain_rc=\$?"
grep "^counters:" /proc/tcp_md5
echo "=== case ok ==="
echo "add 47474 127.0.0.1 kserver123" > /proc/tcp_md5; echo "add1_rc=\$?"
echo "add * 127.0.0.1 kserver123" > /proc/tcp_md5; echo "add2_rc=\$?"
./tcp_md5_guest ok; echo "ok_rc=\$?"
grep "^counters:" /proc/tcp_md5
echo "=== case badkey ==="
echo flush > /proc/tcp_md5
echo "add 47474 127.0.0.1 kserver123" > /proc/tcp_md5
echo "add * 127.0.0.1 kclient999" > /proc/tcp_md5
./tcp_md5_guest badkey; echo "badkey_rc=\$?"
grep "^counters:" /proc/tcp_md5
echo "=== case nomd5 ==="
echo flush > /proc/tcp_md5
echo "add 47474 127.0.0.1 kserver123" > /proc/tcp_md5
./tcp_md5_guest nomd5; echo "nomd5_rc=\$?"
grep "^counters:" /proc/tcp_md5
echo "=== case unexpected ==="
echo flush > /proc/tcp_md5
echo "add * 127.0.0.2 127.0.0.1 kserver123" > /proc/tcp_md5; echo "add3_rc=\$?"
./tcp_md5_guest unexpected; echo "unexpected_rc=\$?"
grep "^counters:" /proc/tcp_md5
echo "=== keys ==="
echo flush > /proc/tcp_md5
echo "add 47474 127.0.0.1 kserver123" > /proc/tcp_md5
grep "^key " /proc/tcp_md5
echo "=== disable ==="
echo disable > /proc/tcp_md5; echo "disable_rc=\$?"
echo flush > /proc/tcp_md5
grep -E "^(tcp_md5 |hook )" /proc/tcp_md5
./tcp_md5_guest plain; echo "plain2_rc=\$?"
grep "^counters:" /proc/tcp_md5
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
for _ in $(seq 1 "${QEMU_TIMEOUT:-300}"); do
  if grep -q "=== DONE ===" "$TMP/serial.log" 2>/dev/null; then DONE=1; break; fi
  kill -0 "$QPID" 2>/dev/null || break
  sleep 1
done
kill "$QPID" 2>/dev/null || true; wait "$QPID" 2>/dev/null || true

echo "qemu_done=$DONE log=$TMP/serial.log"
grep -aE "^(tcp_md5 |hook |counters:|guest |key |=== case|insmod_rc|enable_rc|add[0-9]_rc|disable_rc|plain_rc|ok_rc|badkey_rc|nomd5_rc|unexpected_rc)" "$TMP/serial.log" | sed 's/^/  /' | cut -c1-220

python3 - "$TMP/serial.log" <<'PY'
import re, sys

log = open(sys.argv[1], errors='replace').read()
fail = []
def bad(msg):
    fail.append(msg); print("FAIL", msg)

if '=== DONE ===' not in log:
    bad("guest did not reach DONE")
m = re.search(r'(Oops|Unable to handle|Kernel panic|BUG: |Internal error|CFI check failed)', log)
if m:
    bad(f"kernel fault: {m.group(1)}")

def rc(name):
    m = re.search(rf'^{name}=(\d+)$', log, re.M)
    return int(m.group(1)) if m else None

for name in ('insmod_rc', 'enable_rc', 'add1_rc', 'add2_rc', 'add3_rc', 'disable_rc',
             'lo_rc', 'plain_rc', 'ok_rc', 'badkey_rc', 'nomd5_rc', 'unexpected_rc', 'plain2_rc'):
    v = rc(name)
    if v != 0:
        bad(f"{name}={v} (want 0)")

# state snapshots
states = re.findall(r'^tcp_md5 active=(\d+) allow_patch=(\d+) hooks_patched=(\d+)$', log, re.M)
if not states:
    bad("no tcp_md5 state lines")
else:
    if ('1', '1', '8') not in states:
        bad(f"no post-enable state active=1 allow_patch=1 hooks_patched=8 in {states}")
    if states[-1] != ('0', '1', '0'):
        bad(f"after disable state={states[-1]} want active=0 allow_patch=1 hooks_patched=0")

hooks = re.findall(r'^hook (\S+) target=0x[0-9a-f]+ tramp=0x[0-9a-f]+ n_copy=(\d+) patched=(\d+)$', log, re.M)
patched_names = {n for n, _, p in hooks if p == '1'}
for want in ('tcp_established_options', 'tcp_syn_options', 'tcp_synack_options',
             'tcp_options_write', 'tcp_v4_send_check', 'tcp_v4_send_synack',
             'tcp_v4_send_reset', 'tcp_v4_send_ack'):
    if want not in patched_names:
        bad(f"hook {want} not patched")

def counters():
    rows = re.findall(r'^counters: (.*)$', log, re.M)
    out = []
    for r in rows:
        out.append({k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', r)})
    return out

cs = counters()
if len(cs) < 7:
    bad(f"expected >=7 counter snapshots (pre-enable, plain, ok, badkey, nomd5, unexpected, after-disable), got {len(cs)}")
else:
    c_pre, c_plain, c_ok, c_bad, c_nomd5, c_unexp, c_after = cs[:7]
    if c_pre['tx_signed'] != 0 or c_pre['rx_ok'] != 0:
        bad(f"counters not zero before any traffic: {c_pre}")
    if c_plain['tx_signed'] != 0:
        bad(f"plain-active signed packets ({c_plain['tx_signed']}) with no keys")
    if c_ok['tx_signed'] <= c_plain['tx_signed']:
        bad(f"ok case: tx_signed did not increase ({c_plain['tx_signed']} -> {c_ok['tx_signed']})")
    if c_ok['rx_ok'] <= 0:
        bad(f"ok case: rx_ok={c_ok['rx_ok']} want >0")
    if c_bad['rx_bad'] <= c_ok['rx_bad']:
        bad(f"badkey: rx_bad did not increase ({c_ok['rx_bad']} -> {c_bad['rx_bad']})")
    if c_nomd5['rx_missing'] <= c_bad['rx_missing']:
        bad(f"nomd5: rx_missing did not increase ({c_bad['rx_missing']} -> {c_nomd5['rx_missing']})")
    if c_unexp['rx_unexpected'] <= c_nomd5['rx_unexpected']:
        bad(f"unexpected: rx_unexpected did not increase ({c_nomd5['rx_unexpected']} -> {c_unexp['rx_unexpected']})")
    if c_after['tx_signed'] != c_unexp['tx_signed']:
        bad(f"after disable tx_signed moved ({c_unexp['tx_signed']} -> {c_after['tx_signed']})")

guest = re.findall(r'^guest mode=(\S+) connect_rc=(-?\d+) connected=(\d) data=(\w+)$', log, re.M)
res = {m: (c, d) for m, _, c, d in guest}
for m in ('plain', 'ok'):
    if m not in res or res[m] != ('1', 'ok'):
        bad(f"case {m}: got {res.get(m)} want connected=1 data=ok")
for m in ('badkey', 'nomd5', 'unexpected'):
    if m not in res or res[m][0] != '0':
        bad(f"case {m}: got {res.get(m)} want connected=0")
if len(guest) < 6 or guest[-1][0] != 'plain' or guest[-1][2:] != ('1', 'ok'):
    bad(f"post-disable plain case: got {guest[-1] if guest else None}")

if 'key lport=47474 laddr=* raddr=127.0.0.1/32 keylen=10 key=6b736572766572313233' not in log:
    bad("key listing line for the server key not found")

if fail:
    print(f"FAIL tcp_md5 gate ({len(fail)} failures)")
    sys.exit(1)
print("PASS tcp_md5 gate (own RFC 2385 MD5SIG backport)")
PY
RC=$?
echo "GATE_RC=$RC"
exit "$RC"
