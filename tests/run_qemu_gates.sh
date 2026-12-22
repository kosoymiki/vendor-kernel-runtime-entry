#!/usr/bin/env bash
# run_qemu_gates.sh — probe + SMP stress gate for every built module.
# Env: KB_IMAGE (required), BUSYBOX, QEMU, TMPDIR, OUT (result dir), STRESS_SECS.
set -u
R=$(cd "$(dirname "$0")/.." && pwd)
IMAGE=${KB_IMAGE:?}
BUSYBOX=${BUSYBOX:-$HOME/ae-qemu-gate/bin/busybox}
QEMU=${QEMU:-qemu-system-aarch64}
OUT=${OUT:-${TMPDIR:-/tmp}/qemu-gates-$(date +%Y%m%d-%H%M%S)}
STRESS_SECS=${STRESS_SECS:-3}
mkdir -p "$OUT"
SUM=$OUT/summary.txt
: > "$SUM"
PASS=0; FAIL=0

ko_path() { ls "$R"/dist/out-"$1"/*.ko 2>/dev/null | head -1; }

probe_gate() { # name proc writes expect
  local m=$1 proc=$2 writes=$3 expect=$4 ko; ko=$(ko_path "$m")
  [ -n "$ko" ] || { echo "PROBE $m FAIL no-ko" >> "$SUM"; FAIL=$((FAIL+1)); return; }
  if KB_IMAGE="$IMAGE" BUSYBOX="$BUSYBOX" QEMU="$QEMU" KB_KO="$ko" KB_MODULE_NAME="$m" KB_PROC="$proc" \
     KB_WRITE_VALUES="$writes" KB_EXPECT="$expect" bash "$R/tests/qemu_probe_gate.sh" > "$OUT/probe-$m.log" 2>&1; then
    echo "PROBE $m PASS" >> "$SUM"; PASS=$((PASS+1))
  else
    echo "PROBE $m FAIL log=$OUT/probe-$m.log" >> "$SUM"; FAIL=$((FAIL+1))
  fi
}

smp_gate() { # name proc insmod_args setup_cmds expect expect_re expect_re2
  local m=$1 proc=$2 args=${3:-} setup=${4:-} exp=${5:-} re=${6:-} re2=${7:-} ko
  ko=$(ko_path "$m")
  [ -n "$ko" ] || { echo "SMP $m FAIL no-ko" >> "$SUM"; FAIL=$((FAIL+1)); return; }
  if KB_IMAGE="$IMAGE" BUSYBOX="$BUSYBOX" QEMU="$QEMU" KB_KO="$ko" KB_MODULE_NAME="$m" KB_PROC="$proc" \
     KB_INSMOD_ARGS="$args" KB_SETUP_CMDS="$setup" KB_STRESS_SECS="$STRESS_SECS" KB_BURN=1 \
     KB_EXPECT="$exp" KB_EXPECT_RE="$re" KB_EXPECT_RE2="$re2" \
     bash "$R/tests/qemu_smp_stress_gate.sh" > "$OUT/smp-$m.log" 2>&1; then
    echo "SMP $m PASS" >> "$SUM"; PASS=$((PASS+1))
  else
    echo "SMP $m FAIL log=$OUT/smp-$m.log" >> "$SUM"; FAIL=$((FAIL+1))
  fi
}

probe_gate alloc_tag alloc_tag "0" "alloc_tag allocs="
probe_gate cachestat_mod cachestat_mod "0" "cachestat_mod queries_ok="
probe_gate damon_ctl damon_ctl "0" "damon_ctl writes_ok="
probe_gate iouring_track iouring_track "0" "iouring_track enters="
probe_gate kpaniclog kpaniclog "" "configured="
probe_gate kbootstrap kbootstrap "" "kmorph runtime entry probe"
probe_gate kpatch kpatch "0" "kpatch target="
probe_gate ktramp ktramp "0" "ktramp target="
probe_gate landlock_mod landlock_mod "0" "landlock_mod enforce="
probe_gate lsm_track lsm_track "0" "lsm_track file_open="
probe_gate memcg_track memcg_track "0" "memcg_track unresolved="
probe_gate mglru_probe mglru_probe "0" "mglru_probe stage B"
probe_gate sched_policy sched_policy "0" "sched_policy enabled="
probe_gate sched_track sched_track "0" "sched_track finish_switch="
probe_gate scprobe modules "" "scprobe"
probe_gate syscall_track syscall_track "0" "syscall_track unresolved="
probe_gate tcp_track tcp_track "0" "tcp_track connects="
probe_gate vma_track vma_track "0" "vma_track do_mmap="
probe_gate vma_wrap vma_wrap "0" "vma_wrap attached="
probe_gate vmscan_hook vmscan_hook "0" "vmscan_hook target="
probe_gate tcp_md5 tcp_md5 "0" "tcp_md5 active="

LL_SETUP='echo clear > /proc/landlock_mod
echo "target cat" > /proc/landlock_mod
echo "enforce 1" > /proc/landlock_mod
cat /proc/version >/dev/null 2>&1; [ $? != 0 ] && echo LL_DENY_OK || echo LL_DENY_FAIL
cat /proc/landlock_mod >/dev/null 2>&1; [ $? = 0 ] && echo LL_CTRL_OK || echo LL_CTRL_FAIL'
KP_SETUP='echo 1 > /proc/kpatch; echo "kp_rc=$?"; grep -q "patched=0" /proc/kpatch && echo KP_GUARD_OK || echo KP_GUARD_FAIL'
KT_SETUP='echo 1 > /proc/ktramp; echo "kt_rc=$?"; grep -q "patched=0" /proc/ktramp && echo KT_GUARD_OK || echo KT_GUARD_FAIL'
VH_SETUP='echo 1 > /proc/vmscan_hook; echo "vh_rc=$?"; grep -q "hooked=0" /proc/vmscan_hook && echo VH_GUARD_OK || echo VH_GUARD_FAIL'
SP_SETUP='echo "policy sh 10" > /proc/sched_policy'
VW_SETUP='echo 1 > /proc/vma_wrap'
DC_SETUP='echo "min_age 60000000" > /proc/damon_ctl; cat /sys/module/damon_reclaim/parameters/min_age'
CS_SETUP='echo "/init 0 2" > /proc/cachestat_mod'

smp_gate alloc_tag alloc_tag "" "" "" "alloc_tag allocs=" ""
smp_gate cachestat_mod cachestat_mod "" "$CS_SETUP" "" "queries_ok=1" ""
smp_gate damon_ctl damon_ctl "" "$DC_SETUP" "writes_fail=0" "60000000" ""
smp_gate iouring_track iouring_track "" "" "" "hooks enter=" ""
smp_gate kpaniclog kpaniclog "" "" "" "configured=" ""
smp_gate kpatch kpatch "" "$KP_SETUP" "" "KP_GUARD_OK" ""
smp_gate ktramp ktramp "allow_patch=1" "$KT_SETUP" "" "KT_GUARD_OK" ""
smp_gate landlock_mod landlock_mod "" "$LL_SETUP" "" "LL_DENY_OK" "LL_CTRL_OK"
smp_gate lsm_track lsm_track "" "" "" "hooks file=" ""
smp_gate memcg_track memcg_track "" "" "" "memcg_track unresolved=" ""
smp_gate mglru_probe mglru_probe "" "" "" "shrink_node: reg=" ""
smp_gate sched_policy sched_policy "" "$SP_SETUP" "" "applies=[1-9]" ""
smp_gate sched_track sched_track "" "" "" "finish_switch=[1-9]" ""
smp_gate scprobe modules "" "" "scprobe" "" ""
smp_gate syscall_track syscall_track "" "" "" "syscall_track unresolved=" ""
smp_gate tcp_track tcp_track "" "" "" "hooks conn=" ""
smp_gate vma_track vma_track "" "" "" "do_mmap=[1-9]" ""
smp_gate vma_wrap vma_wrap "allow_patch=1" "$VW_SETUP" "" "wraps=[1-9]" ""
smp_gate vmscan_hook vmscan_hook "allow_patch=1" "$VH_SETUP" "" "VH_GUARD_OK" ""
smp_gate tcp_md5 tcp_md5 "allow_patch=1 allow_smp=1" "echo enable > /proc/tcp_md5" "hooks_patched=8" "" ""

echo "QEMU_GATES_TOTAL pass=$PASS fail=$FAIL out=$OUT" >> "$SUM"
echo "QEMU_GATES_TOTAL pass=$PASS fail=$FAIL out=$OUT"
exit $((FAIL > 0))
