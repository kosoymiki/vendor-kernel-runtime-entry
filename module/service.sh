#!/system/bin/sh
# H2 Runtime Entry (unified): wait for boot + ksud, then load the embedded
# growing base in manifest order. kpaniclog is armed first by the loader.
MODDIR=${0%/*}
export PATH="/data/data/com.termux/files/usr/bin:/system/bin:/system/xbin:$PATH"
LOG="$MODDIR/runtime.log"
{
  echo "===== unified service $(date '+%F %T') ====="
  n=0
  while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ]; do
    [ "$n" -ge 180 ] && { echo "boot_completed timeout"; exit 1; }
    sleep 2; n=$((n+2))
  done
  n=0
  while [ ! -x /data/adb/ksud ]; do
    [ "$n" -ge 120 ] && { echo "ksud timeout"; exit 1; }
    sleep 2; n=$((n+2))
  done
  sh "$MODDIR/runtime-loader.sh" load
  rc=$?
  echo "unified load rc=$rc"
  sh "$MODDIR/runtime-loader.sh" status
  echo "===== unified service done rc=$rc ====="
  exit "$rc"
} >> "$LOG" 2>&1
