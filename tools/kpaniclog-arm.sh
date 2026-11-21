#!/data/data/com.termux/files/usr/bin/bash
# Arm panic capture + oops survival (root required).
#   1. panic_on_oops=0  -> an oops (e.g. the UBSAN trap) no longer reboots the phone
#   2. insmod kpaniclog -> a real panic() is written to the pinned extents before reset
#   3. pin the extents of a 2 MB file on /data (FIEMAP, dm-crypt consistent)
# Idempotent; run at boot from service.d and manually after a kernel change.
# Invoke as (su shell has no bash on PATH):
#   su -c '/data/data/com.termux/files/usr/bin/bash <this script>'
set -u
REPO=${REPO:-/data/data/com.termux/files/home/src/h2-runtime-entry}
PY=${PY:-/data/data/com.termux/files/usr/bin/python3}
MOD=${MOD:-$REPO/modules/kpaniclog/kpaniclog.ko}
FILE=${FILE:-/data/local/tmp/kpaniclog.bin}
LOG=${LOG:-/data/local/tmp/kpaniclog-arm.log}
exec >>"$LOG" 2>&1
echo "=== $(date '+%F %T') arm ==="

if [ -w /proc/sys/kernel/panic_on_oops ]; then
	echo 0 > /proc/sys/kernel/panic_on_oops
	echo "panic_on_oops=$(cat /proc/sys/kernel/panic_on_oops)"
else
	echo "WARN: panic_on_oops not writable"
fi

if ! grep -q '^kpaniclog ' /proc/modules 2>/dev/null; then
	insmod "$MOD" && echo "insmod ok" || echo "WARN: insmod failed rc=$?"
else
	echo "module already loaded"
fi

if [ -r /proc/kpaniclog ]; then
	"$PY" "$REPO/tools/kpaniclog_setup.py" --file "$FILE" --size-mb 2 || echo "WARN: setup failed rc=$?"
	cat /proc/kpaniclog
else
	echo "WARN: /proc/kpaniclog missing"
fi
