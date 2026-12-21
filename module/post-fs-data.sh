#!/system/bin/sh
# H2 Runtime Entry (unified): arm panic capture as early as possible.
# Actual module loads happen in service.sh after boot_completed + ksud.
MODDIR=${0%/*}
export PATH="/data/data/com.termux/files/usr/bin:/system/bin:/system/xbin:$PATH"
{
  echo "$(date '+%F %T') post-fs-data unified arm"
  sh "$MODDIR/runtime-loader.sh" arm
  echo "post-fs-data rc=$?"
} >> "$MODDIR/runtime.log" 2>&1
exit 0
