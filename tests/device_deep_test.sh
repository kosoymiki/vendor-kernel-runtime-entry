#!/data/data/com.termux/files/usr/bin/bash
# device_deep_test.sh — one-module device verifier with durable breadcrumbs.
#
# Each invocation tests exactly one module and writes a synced breadcrumb
# before every risky step, so if the kernel ever freezes the next boot shows
# the exact last completed step. Run as root, one mode per shell call:
#   su -c '/data/data/com.termux/files/usr/bin/bash device_deep_test.sh <mode>'
# Modes: vma_wrap sched_policy landlock_mod damon_ctl cachestat_mod
#        alloc_tag tcp_track tracker:<name> old_ktramp old_vmscan old_kpatch old_mglru old_kpaniclog
set -u
export PATH="/data/data/com.termux/files/usr/bin:/system/bin:/system/xbin:$PATH"
BIN=${BIN:-/data/local/tmp/h2-deep-verify/bin}
KD=${KD:-/data/adb/ksud}
BC=${BC:-/data/local/tmp/h2-test-breadcrumb.log}
MODE=${1:-}
FAILS=0
[ -n "$MODE" ] || { echo "usage: $0 <mode>"; exit 2; }
bc() { printf '%s boot=%s mode=%s step=%s\n' "$(date -u +%FT%TZ)" "$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)" "$MODE" "$*" >> "$BC"; sync; }
ok() { echo "PASS[$MODE] $*"; }
bad() { echo "FAIL[$MODE] $*"; FAILS=$((FAILS + 1)); }
ins() { bc "insmod $1 args=[$2]"; "$KD" insmod "$BIN/$1.ko" $2; local r=$?; bc "insmod_rc=$r"; return $r; }
unld() { bc "rmmod $1"; rmmod "$1" 2>&1; local r=$?; bc "rmmod_rc=$r"; return $r; }
has() { grep -q -- "$1" "$2" 2>/dev/null; }

mkfile() { printf '%s\n' "$2" > "$1"; }

case "$MODE" in
vma_wrap)
  ins vma_wrap "allow_patch=1" || bad "insmod"
  has "attached=0" /proc/vma_wrap && ok "loaded detached (kretprobe)" || bad "proc state"
  bc "attach"
  echo 1 > /proc/vma_wrap; r=$?; [ $r = 0 ] && ok "attach rc=0" || bad "attach rc=$r"
  bc "mmap workload"
  python3 - <<'PY'
import mmap
for _ in range(50):
    m = mmap.mmap(-1, 1048576); m[0:1] = b'x'; m.close()
print("mmap-workload-ok")
PY
  sleep 0.3
  grep -qE "wraps=[1-9]" /proc/vma_wrap && ok "wraps>0" || bad "no wraps counted"
  head -2 /proc/vma_wrap
  head -6 /proc/vma_wrap | tail -3
  bc "detach"
  echo 0 > /proc/vma_wrap
  has "attached=0" /proc/vma_wrap && ok "detached" || bad "still attached"
  unld vma_wrap
  ;;
sched_policy)
  ins sched_policy "" || bad "insmod"
  has "hook finish=1" /proc/sched_policy && ok "hook registered" || bad "hook missing"
  bc "policy set sh 10"
  echo "policy sh 10" > /proc/sched_policy; r=$?; [ $r = 0 ] && ok "policy write rc=0" || bad "policy write rc=$r"
  head -1 /proc/sched_policy
  bc "switch storm"
  /system/bin/sh -c 'i=0; while [ $i -lt 4000 ]; do i=$((i+1)); done'
  sleep 0.3
  head -2 /proc/sched_policy
  grep -qE "applies=[1-9]" /proc/sched_policy && ok "applies>0 (workqueue set_user_nice ran)" || bad "no applies"
  bc "policy off"
  echo off > /proc/sched_policy
  unld sched_policy
  ;;
landlock_mod)
  mkdir -p /data/local/tmp/h2-ll/allow /data/local/tmp/h2-ll/deny
  mkfile /data/local/tmp/h2-ll/allow/f yes
  mkfile /data/local/tmp/h2-ll/deny/f no
  ins landlock_mod "" || bad "insmod"
  has "entry=kretprobe(ret=x0)" /proc/landlock_mod && ok "kretprobe hooks" || bad "hooks"
  bc "policy target cat enforce 1"
  # Dynamic executables (cat, sh) open the linker config, libc and Termux libs
  # as comm=cat/sh; the allowlist must cover the runtime dirs or even the
  # allowed path cannot start.
  echo "allow /data/local/tmp/h2-ll/allow" > /proc/landlock_mod
  echo "allow /system" > /proc/landlock_mod
  echo "allow /apex" > /proc/landlock_mod
  echo "allow /linkerconfig" > /proc/landlock_mod
  echo "allow /data/data/com.termux/files/usr" > /proc/landlock_mod
  echo "allow /proc" > /proc/landlock_mod
  echo "target cat" > /proc/landlock_mod
  echo "enforce 1" > /proc/landlock_mod; r=$?; [ $r = 0 ] && ok "enforce write rc=0" || bad "enforce write rc=$r"
  head -1 /proc/landlock_mod
  bc "cat allowed path"
  cat /data/local/tmp/h2-ll/allow/f >/dev/null 2>&1; r=$?
  [ $r = 0 ] && ok "allowed path opens" || bad "allowed path denied rc=$r"
  bc "cat denied path"
  cat /data/local/tmp/h2-ll/deny/f >/dev/null 2>&1; r=$?
  [ $r != 0 ] && ok "deny path blocked (rc=$r)" || bad "deny path opened: enforce no-op"
  head -1 /proc/landlock_mod
  bc "enforce 0"
  echo "enforce 0" > /proc/landlock_mod
  cat /data/local/tmp/h2-ll/deny/f >/dev/null 2>&1; r=$?
  [ $r = 0 ] && ok "path opens after enforce 0" || bad "still denied rc=$r"
  bc "scoped sh deny + control exemption"
  echo clear > /proc/landlock_mod
  echo "allow /system" > /proc/landlock_mod
  echo "allow /apex" > /proc/landlock_mod
  echo "allow /linkerconfig" > /proc/landlock_mod
  echo "allow /proc" > /proc/landlock_mod
  echo "target sh" > /proc/landlock_mod
  echo "enforce 1" > /proc/landlock_mod
  out=$(/system/bin/sh -c 'read x < /data/local/tmp/h2-ll/deny/f; echo inner_rc=$?')
  echo "$out"
  echo "$out" | grep -q "inner_rc=1" && ok "scoped sh denied" || bad "scoped sh not denied ($out)"
  out2=$(/system/bin/sh -c 'echo "enforce 0" > /proc/landlock_mod; echo ctrl_rc=$?')
  echo "$out2"
  echo "$out2" | grep -q "ctrl_rc=0" && ok "control file exempt from enforcement" || bad "control file blocked ($out2)"
  has "enforce=0" /proc/landlock_mod && ok "enforce back off" || bad "enforce state"
  head -1 /proc/landlock_mod
  unld landlock_mod
  ;;
damon_ctl)
  P=/sys/module/damon_reclaim/parameters
  ins damon_ctl "" || bad "insmod"
  has "filp_open=0x" /proc/damon_ctl && ok "symbols resolved" || bad "unresolved symbols"
  [ -d "$P" ] || { bad "no damon_reclaim params dir"; exit 1; }
  omin=$(cat $P/min_age 2>/dev/null); oen=$(cat $P/enabled 2>/dev/null)
  bc "write min_age"
  echo "min_age 60000000" > /proc/damon_ctl; r=$?
  got=$(cat $P/min_age 2>/dev/null)
  [ $r = 0 ] && [ "$got" = "60000000" ] && ok "min_age applied ($got)" || bad "min_age rc=$r got=$got"
  echo "min_age $omin" > /proc/damon_ctl
  rest=$(cat $P/min_age 2>/dev/null)
  [ "$rest" = "$omin" ] && ok "min_age restored ($rest)" || bad "restore min_age got=$rest want=$omin"
  bc "write enabled same value"
  if [ "$oen" = "Y" ]; then echo "enabled 1" > /proc/damon_ctl; else echo "enabled 0" > /proc/damon_ctl; fi
  e2=$(cat $P/enabled 2>/dev/null)
  [ "$e2" = "$oen" ] && ok "enabled write path ok ($e2)" || bad "enabled changed $oen -> $e2"
  head -2 /proc/damon_ctl
  grep -q "writes_fail=0" /proc/damon_ctl && ok "all writes ok" || bad "writes_fail>0"
  unld damon_ctl
  ;;
cachestat_mod)
  F=/data/local/tmp/h2-cs-test.bin
  dd if=/dev/zero of="$F" bs=4096 count=8 2>/dev/null; cat "$F" >/dev/null
  ins cachestat_mod "" || bad "insmod"
  has "pagecache_get_page=0x" /proc/cachestat_mod && ok "symbols resolved" || bad "unresolved"
  bc "query range"
  echo "$F 0 8" > /proc/cachestat_mod; r=$?
  [ $r = 0 ] && ok "query rc=0" || bad "query rc=$r"
  sed -n '3,5p' /proc/cachestat_mod
  has "queries_ok=1" /proc/cachestat_mod && ok "queries_ok=1" || bad "queries_ok"
  has "present=8" /proc/cachestat_mod && ok "present=8" || bad "present != 8"
  has "uptodate=8" /proc/cachestat_mod && ok "uptodate=8" || bad "uptodate != 8"
  echo 0 > /proc/cachestat_mod
  unld cachestat_mod
  ;;
alloc_tag)
  rmmod alloc_tag 2>/dev/null
  ins alloc_tag "" || bad "insmod"
  has "alloc_tag allocs=" /proc/alloc_tag && ok "proc readable" || bad "proc missing"
  has "unresolved=0" /proc/alloc_tag && ok "no unresolved hooks" || bad "unresolved hooks"
  a0=$(grep -o 'allocs=[0-9]*' /proc/alloc_tag | head -1 | cut -d= -f2)
  bc "alloc workload"
  dd if=/dev/zero of=/dev/null bs=1048576 count=32 2>/dev/null
  sleep 0.2
  a1=$(grep -o 'allocs=[0-9]*' /proc/alloc_tag | head -1 | cut -d= -f2)
  echo "allocs $a0 -> $a1"
  [ "${a1:-0}" -gt "${a0:-0}" ] && ok "allocs increased" || bad "allocs did not increase"
  head -2 /proc/alloc_tag
  ;;
tcp_track)
  rmmod tcp_track 2>/dev/null
  ins tcp_track "" || bad "insmod"
  has "hooks conn=1 accept=1 rcv=1" /proc/tcp_track && ok "hooks conn/accept/rcv" || bad "hooks missing"
  r0=$(grep -o 'rcvs=[0-9]*' /proc/tcp_track | head -1 | cut -d= -f2)
  bc "tcp loopback workload"
  python3 - <<'PY'
import socket, threading
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', 0)); srv.listen(1); port = srv.getsockname()[1]
def acc():
    c, _ = srv.accept(); d = c.recv(16); c.sendall(b'ok'); c.close()
t = threading.Thread(target=acc); t.start()
s = socket.create_connection(('127.0.0.1', port)); s.sendall(b'hello'); s.recv(16); s.close(); t.join(); srv.close()
print("tcp-workload-ok")
PY
  sleep 0.2
  r1=$(grep -o 'rcvs=[0-9]*' /proc/tcp_track | head -1 | cut -d= -f2)
  echo "rcvs $r0 -> $r1"
  [ "${r1:-0}" -gt "${r0:-0}" ] && ok "rcvs increased" || bad "rcvs not increasing"
  head -2 /proc/tcp_track
  ;;
tracker:*)
  N=${MODE#tracker:}
  rmmod "$N" 2>/dev/null
  ins "$N" "" || bad "insmod"
  [ -r "/proc/$N" ] && ok "proc present" || bad "proc missing"
  bc "workload"
  python3 - <<'PY'
import mmap, os
for _ in range(20):
    m = mmap.mmap(-1, 65536); m[0:1] = b'a'; m.close()
for _ in range(20):
    fd = os.open('/proc/meminfo', os.O_RDONLY); os.read(fd, 64); os.close(fd)
print("workload-ok")
PY
  sleep 0.2
  cat "/proc/$N" | head -6
  grep -qE "unresolved=[0-9]+" "/proc/$N" && ok "counter line present" || bad "counter line missing"
  grep -qE "reg=1|hooks |hook " "/proc/$N" && ok "hook status present" || bad "no hook status"
  ;;
old_ktramp)
  rmmod ktramp 2>/dev/null
  ins ktramp "allow_patch=1" || bad "insmod"
  bc "smp guard test"
  out=$(echo 1 > /proc/ktramp 2>&1); r=$?
  [ $r != 0 ] && ok "SMP patch refused rc=$r ($out)" || bad "SMP patch not refused"
  grep -q "patched=0" /proc/ktramp && ok "still unpatched" || bad "patched changed"
  head -2 /proc/ktramp
  unld ktramp
  ins ktramp "" || bad "reinsmod default"
  ;;
old_vmscan)
  rmmod vmscan_hook 2>/dev/null
  ins vmscan_hook "allow_patch=1" || bad "insmod"
  out=$(echo 1 > /proc/vmscan_hook 2>&1); r=$?
  [ $r != 0 ] && ok "SMP patch refused rc=$r ($out)" || bad "SMP patch not refused"
  grep -q "hooked=0" /proc/vmscan_hook && ok "still unhooked" || bad "hooked changed"
  unld vmscan_hook
  ins vmscan_hook "" || bad "reinsmod default"
  ;;
old_kpatch)
  rmmod kpatch 2>/dev/null
  ins kpatch "" || bad "insmod"
  out=$(echo 1 > /proc/kpatch 2>&1); r=$?
  [ $r != 0 ] && ok "SMP patch refused rc=$r ($out)" || bad "SMP patch not refused"
  grep -q "patched=0" /proc/kpatch && ok "still unpatched" || bad "patched changed"
  unld kpatch
  ins kpatch "" || bad "reinsmod default"
  ;;
old_mglru)
  rmmod mglru_probe 2>/dev/null
  ins mglru_probe "" || bad "insmod"
  head -3 /proc/mglru_probe
  grep -q "hits=" /proc/mglru_probe && ok "counters readable" || bad "no counters"
  sleep 0.2
  head -6 /proc/mglru_probe | tail -3
  ;;
old_kpaniclog)
  rmmod kpaniclog 2>/dev/null
  ins kpaniclog "" || bad "insmod"
  head -2 /proc/kpaniclog
  grep -q "configured=" /proc/kpaniclog && ok "kpaniclog ready" || bad "no proc"
  ;;
*)
  echo "unknown mode $MODE"; exit 2 ;;
esac
echo "RESULT[$MODE] fails=$FAILS"
exit $FAILS
