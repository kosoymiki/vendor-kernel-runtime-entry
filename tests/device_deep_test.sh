#!/data/data/com.termux/files/usr/bin/bash
# device_deep_test.sh — one-module device verifier with durable breadcrumbs.
#
# Each invocation tests exactly one module and writes a synced breadcrumb
# before every risky step, so if the kernel ever freezes the next boot shows
# the exact last completed step. Run as root, one mode per shell call:
#   su -c '/data/data/com.termux/files/usr/bin/bash device_deep_test.sh <mode>'
# Modes: vma_wrap sched_policy landlock_mod damon_ctl cachestat_mod
#        alloc_tag tcp_track tcp_md5 tracker:<name> old_ktramp old_vmscan old_kpatch old_mglru old_kpaniclog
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
  rmmod vma_wrap 2>/dev/null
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
  rmmod sched_policy 2>/dev/null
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
  rmmod landlock_mod 2>/dev/null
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
  rmmod damon_ctl 2>/dev/null
  ins damon_ctl "" || bad "insmod"
  has "filp_open=0x" /proc/damon_ctl && ok "symbols resolved" || bad "unresolved symbols"
  has "kernel_read=0x" /proc/damon_ctl && ok "kernel_read resolved" || bad "kernel_read unresolved"
  has "params=21 rw=15 ro=6" /proc/damon_ctl && ok "param table 21 (15 rw, 6 ro)" || bad "param table wrong"
  [ -d "$P" ] || { bad "no damon_reclaim params dir"; exit 1; }
  omin=$(cat $P/min_age 2>/dev/null); oag=$(cat $P/aggr_interval 2>/dev/null); oen=$(cat $P/enabled 2>/dev/null); oq=$(cat $P/quota_ms 2>/dev/null)
  bc "legacy + generic min_age"
  echo "min_age 60000000" > /proc/damon_ctl; r=$?
  got=$(cat $P/min_age 2>/dev/null)
  [ $r = 0 ] && [ "$got" = "60000000" ] && ok "legacy min_age applied ($got)" || bad "min_age rc=$r got=$got"
  echo "set min_age $omin" > /proc/damon_ctl; r=$?
  rest=$(cat $P/min_age 2>/dev/null)
  [ $r = 0 ] && [ "$rest" = "$omin" ] && ok "generic set min_age restored ($rest)" || bad "restore min_age rc=$r got=$rest want=$omin"
  bc "generic set/get quota_ms"
  echo "set quota_ms 123456" > /proc/damon_ctl; r=$?
  g1=$(cat $P/quota_ms 2>/dev/null)
  [ $r = 0 ] && [ "$g1" = "123456" ] && ok "set quota_ms applied ($g1)" || bad "set quota_ms rc=$r got=$g1"
  has "last_param=quota_ms" /proc/damon_ctl && ok "readback last_param recorded" || bad "no readback"
  echo "get quota_ms" > /proc/damon_ctl; r=$?
  [ $r = 0 ] && has "last_value=123456" /proc/damon_ctl && ok "get quota_ms value" || bad "get quota_ms rc=$r"
  echo "set quota_ms $oq" > /proc/damon_ctl
  [ "$(cat $P/quota_ms 2>/dev/null)" = "$oq" ] && ok "quota_ms restored" || bad "quota_ms restore failed"
  echo "aggr $oag" > /proc/damon_ctl; r=$?
  [ $r = 0 ] && [ "$(cat $P/aggr_interval 2>/dev/null)" = "$oag" ] && ok "legacy aggr shortcut ok" || bad "aggr shortcut rc=$r"
  echo "get kdamond_pid" > /proc/damon_ctl; r=$?
  [ $r = 0 ] && has "last_param=kdamond_pid" /proc/damon_ctl && ok "get ro param kdamond_pid" || bad "get kdamond_pid rc=$r"
  if [ "$oen" = "Y" ]; then echo "enabled 1" > /proc/damon_ctl; else echo "enabled 0" > /proc/damon_ctl; fi
  e2=$(cat $P/enabled 2>/dev/null)
  [ "$e2" = "$oen" ] && ok "enabled write path ok ($e2)" || bad "enabled changed $oen -> $e2"
  head -2 /proc/damon_ctl
  grep -q "writes_fail=0" /proc/damon_ctl && ok "all valid writes ok" || bad "writes_fail>0"
  bc "negative writes"
  echo "set kdamond_pid 1" > /proc/damon_ctl 2>/dev/null; r=$?
  [ $r != 0 ] && ok "ro param set rejected rc=$r" || bad "ro param set accepted"
  echo "set nosuch 1" > /proc/damon_ctl 2>/dev/null; r=$?
  [ $r != 0 ] && ok "unknown param rejected rc=$r" || bad "unknown param accepted"
  unld damon_ctl
  ;;
cachestat_mod)
  F=/data/local/tmp/h2-cs-test.bin
  dd if=/dev/zero of="$F" bs=4096 count=8 2>/dev/null; cat "$F" >/dev/null
  rmmod cachestat_mod 2>/dev/null
  ins cachestat_mod "" || bad "insmod"
  has "xas_find=0x" /proc/cachestat_mod && ok "xas_find resolved" || bad "xas_find unresolved"
  has "xas_get_mark=0x" /proc/cachestat_mod && ok "xas_get_mark resolved" || bad "xas_get_mark unresolved"
  has "mem_cgroup_from_id=0x" /proc/cachestat_mod && ok "memcg symbols resolved" || bad "memcg unresolved"
  bc "query range"
  echo "$F 0 8" > /proc/cachestat_mod; r=$?
  [ $r = 0 ] && ok "query rc=0" || bad "query rc=$r"
  grep -E "^(last_path|nr_cache)" /proc/cachestat_mod
  has "queries_ok=1" /proc/cachestat_mod && ok "queries_ok=1" || bad "queries_ok"
  has "nr_cache=8 nr_dirty=0 nr_writeback=0 nr_evicted=0 nr_recently_evicted=0" /proc/cachestat_mod && ok "7.4 cachestat fields (nr_cache=8 clean)" || bad "7.4 cachestat fields wrong"
  echo "$F 2 3" > /proc/cachestat_mod; r=$?
  [ $r = 0 ] && has "nr_cache=3 " /proc/cachestat_mod && ok "subrange nr_cache=3" || bad "subrange rc=$r"
  echo "pin $F" > /proc/cachestat_mod; r=$?
  [ $r = 0 ] && has "pinned=1" /proc/cachestat_mod && ok "pin rc=0 pinned=1" || bad "pin rc=$r"
  echo unpin > /proc/cachestat_mod; r=$?
  [ $r = 0 ] && has "pinned=0" /proc/cachestat_mod && ok "unpin ok" || bad "unpin rc=$r"
  echo "$F 0 0" > /proc/cachestat_mod 2>/dev/null; r=$?
  [ $r != 0 ] && ok "nr=0 rejected rc=$r" || bad "nr=0 accepted"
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
  has "mglru_probe stage B policy" /proc/mglru_probe && ok "proc header" || bad "no proc header"
  for h in shrink_node shrink_node_memcgs get_scan_count page_referenced shrink_slab do_try_to_free_pages; do
    grep -q "^$h: reg=1 err=0" /proc/mglru_probe && ok "hook $h registered" || bad "hook $h not registered"
  done
  grep -q "^sum mode=" /proc/mglru_probe && ok "sum line present" || bad "no sum line"
  bc "mode writes"
  for m in 1 2 3 4 5 0; do
    echo $m > /proc/mglru_probe; r=$?
    grep -q "policy_mode=$m " /proc/mglru_probe && ok "mode $m accepted (rc=$r)" || bad "mode $m not applied rc=$r"
  done
  echo 6 > /proc/mglru_probe 2>/dev/null; r=$?
  [ $r != 0 ] && ok "invalid mode 6 rejected rc=$r" || bad "mode 6 accepted"
  echo x > /proc/mglru_probe 2>/dev/null; r=$?
  [ $r != 0 ] && ok "garbage rejected rc=$r" || bad "garbage accepted"
  grep -q "policy_mode=0 " /proc/mglru_probe && ok "policy_mode back to 0" || bad "policy_mode moved"
  bc "generation clock workload"
  F=/data/local/tmp/h2-mglru-gen.bin
  dd if=/dev/zero of="$F" bs=4096 count=1024 2>/dev/null
  a0=$(grep -o ' acc=[0-9]*' /proc/mglru_probe | head -1 | tr -dc '0-9')
  cat "$F" > /dev/null; cat "$F" > /dev/null
  sleep 0.2
  a1=$(grep -o ' acc=[0-9]*' /proc/mglru_probe | head -1 | tr -dc '0-9')
  echo "acc $a0 -> $a1"
  [ "${a1:-0}" -gt "${a0:-0}" ] && ok "mark_page_accessed clock moves" || bad "acc did not move"
  g1=$(grep -o ' gen=[0-9]*' /proc/mglru_probe | head -1 | tr -dc '0-9')
  [ "${g1:-0}" -ge 2 ] && ok "cur_gen advanced ($g1)" || bad "cur_gen not advancing ($g1)"
  unld mglru_probe
  ;;
old_kpaniclog)
  rmmod kpaniclog 2>/dev/null
  ins kpaniclog "" || bad "insmod"
  head -2 /proc/kpaniclog
  grep -q "configured=" /proc/kpaniclog && ok "kpaniclog ready" || bad "no proc"
  ;;
tcp_md5)
  rmmod tcp_md5 2>/dev/null
  ins tcp_md5 "allow_patch=1 allow_smp=1" || bad "insmod"
  has "tcp_md5 active=0" /proc/tcp_md5 && ok "loaded inert" || bad "proc missing"
  echo 0 > /proc/tcp_md5
  bc "enable (stop_machine patch on SMP)"
  echo enable > /proc/tcp_md5; r=$?
  [ $r = 0 ] && has "hooks_patched=11" /proc/tcp_md5 && ok "enabled rc=0 hooks_patched=11" || bad "enable rc=$r"
  echo "add 47878 127.0.0.1 devkey1" > /proc/tcp_md5; r=$?
  echo "add * 127.0.0.1 devkey1" > /proc/tcp_md5; r2=$?
  [ $r = 0 ] && [ $r2 = 0 ] && ok "keys added" || bad "key add rc=$r/$r2"
  bc "loopback md5 ok case"
  if python3 "$(dirname "$0")/tcp_md5_dev.py" ok; then ok "md5 loopback handshake + data"; else bad "md5 loopback failed"; fi
  sleep 0.2
  ts=$(grep -o 'tx_signed=[0-9]*' /proc/tcp_md5 | head -1 | cut -d= -f2)
  ro=$(grep -o 'rx_ok=[0-9]*' /proc/tcp_md5 | head -1 | cut -d= -f2)
  [ "${ts:-0}" -gt 0 ] && [ "${ro:-0}" -gt 0 ] && ok "signed+verified traffic (tx_signed=$ts rx_ok=$ro)" || bad "counters tx_signed=$ts rx_ok=$ro"
  bc "badkey case"
  echo flush > /proc/tcp_md5
  echo "add 47878 127.0.0.1 devkey1" > /proc/tcp_md5
  echo "add * 127.0.0.1 devkeyX" > /proc/tcp_md5
  if python3 "$(dirname "$0")/tcp_md5_dev.py" badkey; then ok "bad-key connection dropped"; else bad "bad-key connection accepted"; fi
  rb=$(grep -o 'rx_bad=[0-9]*' /proc/tcp_md5 | head -1 | cut -d= -f2)
  [ "${rb:-0}" -gt 0 ] && ok "rx_bad counted ($rb)" || bad "rx_bad=0"
  bc "IPv6 MD5 ok case"
  echo flush > /proc/tcp_md5
  echo "add v6 47879 ::1 devkey1" > /proc/tcp_md5
  echo "add v6 * ::1 devkey1" > /proc/tcp_md5
  if python3 "$(dirname "$0")/tcp_md5_dev.py" v6ok; then ok "IPv6 MD5 loopback handshake + data"; else bad "IPv6 MD5 loopback failed"; fi
  v6s=$(grep -o 'v6_signed=[0-9]*' /proc/tcp_md5 | head -1 | cut -d= -f2)
  [ "${v6s:-0}" -gt 0 ] && ok "v6_signed counted ($v6s)" || bad "v6_signed=0"
  bc "IPv6 MD5 badkey"
  echo flush > /proc/tcp_md5
  echo "add v6 47879 ::1 devkey1" > /proc/tcp_md5
  echo "add v6 * ::1 devkeyX" > /proc/tcp_md5
  if python3 "$(dirname "$0")/tcp_md5_dev.py" v6badkey; then ok "IPv6 bad-key dropped"; else bad "IPv6 bad-key accepted"; fi
  bc "TCP-AO HMAC-SHA256 (IPv4) ok case"
  echo flush > /proc/tcp_md5
  AOKEY='hex:0102030405060708090a0b0c0d0e0f10'
  echo "ao add 47880 127.0.0.1 2 7 7 16 $AOKEY" > /proc/tcp_md5
  echo "ao add * 127.0.0.1 2 7 7 16 $AOKEY" > /proc/tcp_md5
  if python3 "$(dirname "$0")/tcp_md5_dev.py" ao_ok; then ok "TCP-AO IPv4 handshake + data"; else bad "TCP-AO IPv4 failed"; fi
  ao=$(grep -o 'ao_ok=[0-9]*' /proc/tcp_md5 | head -1 | cut -d= -f2)
  [ "${ao:-0}" -gt 0 ] && ok "ao_ok counted ($ao)" || bad "ao_ok=0"
  bc "TCP-AO IPv4 badkey"
  echo flush > /proc/tcp_md5
  echo "ao add 47880 127.0.0.1 2 7 7 16 $AOKEY" > /proc/tcp_md5
  echo "ao add * 127.0.0.1 2 7 7 16 hex:101112131415161718191a1b1c1d1e20" > /proc/tcp_md5
  if python3 "$(dirname "$0")/tcp_md5_dev.py" ao_badkey; then ok "TCP-AO bad-key dropped"; else bad "TCP-AO bad-key accepted"; fi
  bc "TCP-AO AES-128-CMAC (IPv6) ok case"
  echo flush > /proc/tcp_md5
  echo "ao add v6 47881 ::1 3 9 9 16 $AOKEY" > /proc/tcp_md5
  echo "ao add v6 * ::1 3 9 9 16 $AOKEY" > /proc/tcp_md5
  if python3 "$(dirname "$0")/tcp_md5_dev.py" ao_v6ok; then ok "TCP-AO IPv6 CMAC handshake + data"; else bad "TCP-AO IPv6 CMAC failed"; fi
  bc "disable"
  echo disable > /proc/tcp_md5; r=$?
  [ $r = 0 ] && has "hooks_patched=0" /proc/tcp_md5 && ok "disabled hooks restored" || bad "disable rc=$r"
  echo flush > /proc/tcp_md5
  if python3 "$(dirname "$0")/tcp_md5_dev.py" plain; then ok "plain loopback works after disable"; else bad "plain loopback broken after disable"; fi
  unld tcp_md5
  ;;
*)
  echo "unknown mode $MODE"; exit 2 ;;
esac
echo "RESULT[$MODE] fails=$FAILS"
exit $FAILS
