#!/usr/bin/env bash
# tcp_md5 gate: proves the own RFC 2385 TCP MD5SIG + RFC 5925 TCP-AO
# backport (CONFIG_TCP_MD5SIG=n, CONFIG_TCP_AO=n) on the stock Image,
# loopback-only, single vCPU (allow_patch=1, allow_smp=0):
#   enable -> 11 prologue trampolines patched + v4/v6 LOCAL_IN verify hooks
#   IPv4 MD5: plain / ok / badkey / nomd5 / unexpected
#   IPv6 MD5: v6plain / v6ok / v6bad / v6nomd5
#   IPv4 AO:  ao_ok (HMAC-SHA1) / ao_bad / ao_nomac / ao_sha256 / ao_cmac
#   IPv6 AO:  ao_v6ok (HMAC-SHA256) / ao_v6bad
#   disable -> hooks restored, keys flushed, plain TCP works, counters frozen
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

K1='hex:0102030405060708090a0b0c0d0e0f10'
K2='hex:101112131415161718191a1b1c1d1e20'
KCMAC='hex:00112233445566778899aabbccddeeff'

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

echo "=== case ok (v4 MD5) ==="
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
grep "^key " /proc/tcp_md5
./tcp_md5_guest unexpected; echo "unexpected_rc=\$?"
grep "^counters:" /proc/tcp_md5

echo "=== case v6plain ==="
echo flush > /proc/tcp_md5
./tcp_md5_guest v6plain; echo "v6plain_rc=\$?"
grep "^counters:" /proc/tcp_md5

echo "=== case v6ok (v6 MD5) ==="
echo "add v6 47475 ::1 kserver123" > /proc/tcp_md5; echo "v6add1_rc=\$?"
echo "add v6 * ::1 kserver123" > /proc/tcp_md5; echo "v6add2_rc=\$?"
./tcp_md5_guest v6ok; echo "v6ok_rc=\$?"
grep "^counters:" /proc/tcp_md5

echo "=== case v6bad ==="
echo flush > /proc/tcp_md5
echo "add v6 47475 ::1 kserver123" > /proc/tcp_md5
echo "add v6 * ::1 kclient999" > /proc/tcp_md5
./tcp_md5_guest v6bad; echo "v6bad_rc=\$?"
grep "^counters:" /proc/tcp_md5

echo "=== case v6nomd5 ==="
echo flush > /proc/tcp_md5
echo "add v6 47475 ::1 kserver123" > /proc/tcp_md5
./tcp_md5_guest v6nomd5; echo "v6nomd5_rc=\$?"
grep "^counters:" /proc/tcp_md5

echo "=== case ao_ok (v4 AO HMAC-SHA1 maclen=12) ==="
echo flush > /proc/tcp_md5
echo "ao add 47476 127.0.0.1 1 7 7 12 $K1" > /proc/tcp_md5; echo "aoadd1_rc=\$?"
echo "ao add * 127.0.0.1 1 7 7 12 $K1" > /proc/tcp_md5; echo "aoadd2_rc=\$?"
./tcp_md5_guest ao_ok; echo "ao_ok_rc=\$?"
grep "^counters:" /proc/tcp_md5

echo "=== case ao_bad ==="
echo flush > /proc/tcp_md5
echo "ao add 47476 127.0.0.1 1 7 7 12 $K1" > /proc/tcp_md5
echo "ao add * 127.0.0.1 1 7 7 12 $K2" > /proc/tcp_md5
./tcp_md5_guest ao_bad; echo "ao_bad_rc=\$?"
grep "^counters:" /proc/tcp_md5

echo "=== case ao_nomac ==="
echo flush > /proc/tcp_md5
echo "ao add 47476 127.0.0.1 1 7 7 12 $K1" > /proc/tcp_md5
./tcp_md5_guest ao_nomac; echo "ao_nomac_rc=\$?"
grep "^counters:" /proc/tcp_md5

echo "=== case ao_sha256 (v4 AO HMAC-SHA256 maclen=16) ==="
echo flush > /proc/tcp_md5
echo "ao add 47479 127.0.0.1 2 5 5 16 $K1" > /proc/tcp_md5; echo "aosha1_rc=\$?"
echo "ao add * 127.0.0.1 2 5 5 16 $K1" > /proc/tcp_md5; echo "aosha2_rc=\$?"
./tcp_md5_guest ao_sha256; echo "ao_sha256_rc=\$?"
grep "^counters:" /proc/tcp_md5

echo "=== case ao_cmac (v4 AO AES-128-CMAC maclen=16) ==="
echo flush > /proc/tcp_md5
echo "ao add 47478 127.0.0.1 3 3 3 16 $KCMAC" > /proc/tcp_md5; echo "aocmac1_rc=\$?"
echo "ao add * 127.0.0.1 3 3 3 16 $KCMAC" > /proc/tcp_md5; echo "aocmac2_rc=\$?"
./tcp_md5_guest ao_cmac; echo "ao_cmac_rc=\$?"
grep "^counters:" /proc/tcp_md5

echo "=== case ao_v6ok (v6 AO HMAC-SHA256 maclen=16) ==="
echo flush > /proc/tcp_md5
echo "ao add v6 47477 ::1 2 9 9 16 $K1" > /proc/tcp_md5; echo "aov6add1_rc=\$?"
echo "ao add v6 * ::1 2 9 9 16 $K1" > /proc/tcp_md5; echo "aov6add2_rc=\$?"
./tcp_md5_guest ao_v6ok; echo "ao_v6ok_rc=\$?"
grep "^counters:" /proc/tcp_md5

echo "=== case ao_v6bad ==="
echo flush > /proc/tcp_md5
echo "ao add v6 47477 ::1 2 9 9 16 $K1" > /proc/tcp_md5
echo "ao add v6 * ::1 2 9 9 16 $K2" > /proc/tcp_md5
./tcp_md5_guest ao_v6bad; echo "ao_v6bad_rc=\$?"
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
grep -aE "^(tcp_md5 |hook |counters:|guest |key |=== case|insmod_rc|enable_rc|add[0-9]_rc|disable_rc|plain_rc|ok_rc|badkey_rc|nomd5_rc|unexpected_rc|v6.*_rc|ao.*_rc)" "$TMP/serial.log" | sed 's/^/  /' | cut -c1-260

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

rc_names = ('insmod_rc', 'enable_rc', 'add1_rc', 'add2_rc', 'add3_rc', 'disable_rc',
            'lo_rc', 'plain_rc', 'ok_rc', 'badkey_rc', 'nomd5_rc', 'unexpected_rc',
            'v6plain_rc', 'v6add1_rc', 'v6add2_rc', 'v6ok_rc', 'v6bad_rc', 'v6nomd5_rc',
            'aoadd1_rc', 'aoadd2_rc', 'ao_ok_rc', 'ao_bad_rc', 'ao_nomac_rc',
            'aosha1_rc', 'aosha2_rc', 'ao_sha256_rc',
            'aocmac1_rc', 'aocmac2_rc', 'ao_cmac_rc',
            'aov6add1_rc', 'aov6add2_rc', 'ao_v6ok_rc', 'ao_v6bad_rc', 'plain2_rc')
for name in rc_names:
    v = rc(name)
    if v != 0:
        bad(f"{name}={v} (want 0)")

states = re.findall(r'^tcp_md5 active=(\d+) allow_patch=(\d+) hooks_patched=(\d+)$', log, re.M)
if not states or ('1', '1', '11') not in states:
    bad(f"no post-enable state active=1 allow_patch=1 hooks_patched=11 in {states}")
if states and states[-1] != ('0', '1', '0'):
    bad(f"after disable state={states[-1]} want active=0 allow_patch=1 hooks_patched=0")

hooks = re.findall(r'^hook (\S+) target=0x[0-9a-f]+ tramp=0x[0-9a-f]+ n_copy=(\d+) patched=(\d+)$', log, re.M)
patched_names = {n for n, _, p in hooks if p == '1'}
for want in ('tcp_established_options', 'tcp_syn_options', 'tcp_synack_options',
             'tcp_options_write', 'tcp_v4_send_check', 'tcp_v4_send_synack',
             'tcp_v4_send_reset', 'tcp_v4_send_ack',
             'tcp_v6_send_check', 'tcp_v6_send_synack', 'tcp_v6_send_reset'):
    if want not in patched_names:
        bad(f"hook {want} not patched")

def counters():
    rows = re.findall(r'^counters: (.*)$', log, re.M)
    return [{k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', r)} for r in rows]

cs = counters()
# Snapshots follow each case header in init order.
names = ['pre', 'plain', 'ok', 'badkey', 'nomd5', 'unexpected',
         'v6plain', 'v6ok', 'v6bad', 'v6nomd5',
         'ao_ok', 'ao_bad', 'ao_nomac', 'ao_sha256', 'ao_cmac',
         'ao_v6ok', 'ao_v6bad', 'after_disable']
if len(cs) != len(names):
    bad(f"expected {len(names)} counter snapshots, got {len(cs)}")
    C = {}
else:
    C = dict(zip(names, cs))
    if C['pre']['tx_signed'] or C['pre']['rx_ok']:
        bad(f"counters not zero before traffic: {C['pre']}")
    if C['plain']['tx_signed']:
        bad(f"plain-active signed packets: {C['plain']}")
    for case in ('ok', 'v6ok', 'ao_ok', 'ao_sha256', 'ao_cmac', 'ao_v6ok'):
        if C[case]['rx_ok'] <= 0 or C[case]['tx_signed'] <= C['plain']['tx_signed']:
            bad(f"{case}: handshake/data not verified: {C[case]}")
    for case, field in (('badkey', 'rx_bad'), ('v6bad', 'rx_bad'),
                        ('ao_bad', 'ao_bad'), ('ao_v6bad', 'ao_bad')):
        prev = cs[names.index(case) - 1]
        if C[case][field] <= prev[field]:
            bad(f"{case}: {field} did not increase ({prev[field]} -> {C[case][field]})")
    for case, field in (('nomd5', 'rx_missing'), ('v6nomd5', 'rx_missing'),
                        ('ao_nomac', 'rx_missing')):
        prev = cs[names.index(case) - 1]
        if C[case][field] <= prev[field]:
            bad(f"{case}: {field} did not increase ({prev[field]} -> {C[case][field]})")
    prev = cs[names.index('unexpected') - 1]
    if C['unexpected']['rx_unexpected'] <= prev['rx_unexpected']:
        bad("unexpected: rx_unexpected did not increase")
    if C['after_disable']['tx_signed'] != C['ao_v6bad']['tx_signed']:
        bad(f"after disable tx_signed moved ({C['ao_v6bad']['tx_signed']} -> {C['after_disable']['tx_signed']})")
    if C['ao_ok']['ao_ok'] <= 0 or C['ao_v6ok']['v6_signed'] <= 0:
        bad(f"AO/v6 counters not incremented: {C['ao_ok']} {C['ao_v6ok']}")

guest = re.findall(r'^guest mode=(\S+) connect_rc=(-?\d+) connected=(\d) data=(\w+)$', log, re.M)
res = {m: (c, d) for m, _, c, d in guest}
for m in ('plain', 'ok', 'v6plain', 'v6ok', 'ao_ok', 'ao_sha256',
          'ao_cmac', 'ao_v6ok'):
    if res.get(m) != ('1', 'ok'):
        bad(f"case {m}: got {res.get(m)} want connected=1 data=ok")
for m in ('badkey', 'nomd5', 'unexpected', 'v6bad', 'v6nomd5',
          'ao_bad', 'ao_nomac', 'ao_v6bad'):
    if res.get(m, ('?',))[0] != '0':
        bad(f"case {m}: got {res.get(m)} want connected=0")
if not guest or guest[-1][0] != 'plain' or guest[-1][2:] != ('1', 'ok'):
    bad(f"post-disable plain case: got {guest[-1] if guest else None}")

if 'family=v4 auth=md5 lport=47474 laddr=* raddr=127.0.0.1/32 keylen=10 key=6b736572766572313233' not in log:
    bad("key listing line for the v4 MD5 server key not found")

if fail:
    print(f"FAIL tcp_md5 gate ({len(fail)} failures)")
    sys.exit(1)
print("PASS tcp_md5 gate (RFC 2385 MD5SIG + RFC 5925 TCP-AO, IPv4+IPv6)")
PY
RC=$?
echo "GATE_RC=$RC"
exit "$RC"
