#!/system/bin/sh
# Unified H2 Runtime Entry loader (growing module base).
# Loads every .ko embedded in bin/ according to bin/modules.manifest.tsv.
# New modules join the base by adding a manifest row + .ko at package time.
# Load order is manifest order; kpaniclog is armed first and panic_on_oops
# is set to 0 (original value backed up once) so an Oops stays recoverable
# and is captured by kmsg_dump instead of immediately rebooting the phone.
MODDIR=${RUNTIME_MODDIR:-${0%/*}}
case "$MODDIR" in ''|.|runtime-loader.sh) MODDIR=$(pwd) ;; esac
BIN="$MODDIR/bin"
LOG="$MODDIR/runtime.log"
MANIFEST="$BIN/modules.manifest.tsv"
PANIC_FILE=${KPANICLOG_FILE:-/data/local/tmp/kpaniclog.bin}
export PATH="/data/data/com.termux/files/usr/bin:/system/bin:/system/xbin:$PATH"
log() { echo "[runtime-entry] $(date '+%F %T') $*" >> "$LOG" 2>/dev/null; echo "[runtime-entry] $*"; }
loaded_mod() { grep -q "^$1 " /proc/modules 2>/dev/null; }
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" 2>/dev/null | awk '{print $1}'
  elif [ -x /data/adb/ksu/bin/busybox ]; then /data/adb/ksu/bin/busybox sha256sum "$1" 2>/dev/null | awk '{print $1}'
  else echo ""; fi
}
insmod_any() {
  ko=$1; params=$2
  if [ -x /data/adb/ksud ]; then
    if [ -n "$params" ] && [ "$params" != "-" ]; then /data/adb/ksud insmod "$ko" $params
    else /data/adb/ksud insmod "$ko"; fi
  elif command -v ksud >/dev/null 2>&1; then
    if [ -n "$params" ] && [ "$params" != "-" ]; then ksud insmod "$ko" $params
    else ksud insmod "$ko"; fi
  else
    if [ -n "$params" ] && [ "$params" != "-" ]; then insmod "$ko" $params
    else insmod "$ko"; fi
  fi
}
find_python() {
  for c in /data/data/com.termux/files/usr/bin/python3 python3 /data/data/com.termux/files/usr/bin/python python; do
    if [ -x "$c" ]; then echo "$c"; return 0; fi
    if command -v "$c" >/dev/null 2>&1; then command -v "$c"; return 0; fi
  done
  return 1
}
health_ok() {
  name=$1; proc=$2
  loaded_mod "$name" || return 1
  [ -z "$proc" ] || [ "$proc" = "-" ] || [ -r "/proc/$proc" ] || return 1
  return 0
}
load_one() {
  name=$1; file=$2; want_sha=$3; proc=$4; params=$5
  ko="$BIN/$file"
  if loaded_mod "$name"; then log "adopt $name (already loaded)"; return 0; fi
  [ -f "$ko" ] || { log "FAIL $name: missing $ko"; return 1; }
  if [ -n "$want_sha" ] && [ "$want_sha" != "-" ]; then
    got=$(sha256_of "$ko")
    if [ -n "$got" ] && [ "$got" != "$want_sha" ]; then log "FAIL $name: sha256 $got != $want_sha"; return 1; fi
  fi
  log "load $name ko=$ko params=$params"
  insmod_any "$ko" "$params" >> "$LOG" 2>&1; rc=$?
  # Poll for health instead of a fixed 1 s sleep: 10 x 0.2 s bounded wait.
  tries=0; healthy=0
  while [ "$tries" -lt 10 ]; do
    if health_ok "$name" "$proc"; then healthy=1; break; fi
    sleep 0.2 2>/dev/null || sleep 1
    tries=$((tries+1))
  done
  if [ "$healthy" != 1 ]; then
    log "FAIL $name: not healthy after insmod rc=$rc; rolling back with rmmod"
    rmmod "$name" >> "$LOG" 2>&1 || log "WARN $name: rmmod rollback failed rc=$?"
    return 1
  fi
  log "OK $name loaded proc=${proc:-none}"
  return 0
}
setup_kpaniclog() {
  loaded_mod kpaniclog || return 0
  [ -r /proc/kpaniclog ] || { log "WARN kpaniclog: /proc/kpaniclog missing"; return 0; }
  py=$(find_python || true)
  if [ -z "$py" ]; then log "WARN kpaniclog: python3 not found; extents not configured"; return 0; fi
  if [ -f "$MODDIR/tools/kpaniclog_setup.py" ]; then
    log "kpaniclog: configuring pinned file $PANIC_FILE"
    "$py" "$MODDIR/tools/kpaniclog_setup.py" --file "$PANIC_FILE" --size-mb 2 >> "$LOG" 2>&1 || log "WARN kpaniclog: setup failed rc=$?"
    cat /proc/kpaniclog >> "$LOG" 2>&1 || true
    # Prove the raw write path in normal context before trusting it in panic
    # context. On live UFS/dm-crypt the bio may return EIO; then unconfigure
    # so a panic dump attempt can never stall the reset path. The forensic
    # collector/watcher + OEM last_kmsg remain the primary capture channel.
    echo writetest > /proc/kpaniclog 2>/dev/null || true
    err=$(sed -n 's/.*last_err=\(-?[0-9]*\).*/\1/p' /proc/kpaniclog 2>/dev/null | head -1)
    if [ "$err" = "0" ]; then
      dd if=/dev/zero of="$PANIC_FILE" bs=512 count=1 conv=notrunc 2>/dev/null || true
      log "kpaniclog: writetest ok (header cleared)"
    else
      echo none > /proc/kpaniclog 2>/dev/null || true
      log "WARN kpaniclog: writetest last_err=${err:-unknown}; raw target unconfigured"
    fi
  else
    log "WARN kpaniclog: setup tool missing in module/tools"
  fi
}
arm_panic() {
  if [ -r /proc/sys/kernel/panic_on_oops ]; then
    orig=$(cat /proc/sys/kernel/panic_on_oops 2>/dev/null)
    case "$orig" in ''|*[!0-9-]*) orig=1 ;; esac
    if [ ! -e "$MODDIR/.panic_on_oops.orig" ]; then printf '%s' "$orig" > "$MODDIR/.panic_on_oops.orig" 2>/dev/null || true; fi
    if echo 0 > /proc/sys/kernel/panic_on_oops 2>/dev/null; then log "arm: panic_on_oops 0 (orig=$orig)"; else log "WARN arm: cannot write panic_on_oops"; fi
  fi
  if [ -f "$BIN/kpaniclog.ko" ]; then
    load_one kpaniclog kpaniclog.ko - kpaniclog - || log "WARN arm: kpaniclog load failed"
    setup_kpaniclog
  else
    log "arm: kpaniclog.ko not embedded; collector/watcher remains userspace fallback"
  fi
}
load_all() {
  fails=0
  arm_panic
  if [ ! -f "$MANIFEST" ]; then log "FAIL manifest missing: $MANIFEST"; return 1; fi
  tab=$(printf '\t')
  while IFS="$tab" read -r name file sha proc params; do
    [ -n "$name" ] || continue
    [ "$name" = "name" ] && continue
    [ "$name" = "kpaniclog" ] && continue
    load_one "$name" "$file" "$sha" "$proc" "$params" || fails=$((fails+1))
  done < "$MANIFEST"
  if [ "$fails" -gt 0 ]; then log "load_all done with failures=$fails"; return 1; fi
  log "load_all done: all healthy"
  return 0
}
load_named() {
  want=$1; tab=$(printf '\t'); found=0
  while IFS="$tab" read -r name file sha proc params; do
    [ -n "$name" ] || continue
    [ "$name" = "name" ] && continue
    if [ "$name" = "$want" ]; then
      found=1
      if [ "$want" = "kpaniclog" ]; then arm_panic; return $?; fi
      load_one "$name" "$file" "$sha" "$proc" "$params"; return $?
    fi
  done < "$MANIFEST"
  log "FAIL load_named: $want not in manifest"
  return 1
}
show_status() {
  echo "h2-runtime-entry status moddir=$MODDIR"
  tab=$(printf '\t')
  procs=""
  if [ -f "$MANIFEST" ]; then
    while IFS="$tab" read -r name file sha proc params; do
      [ -n "$name" ] || continue
      [ "$name" = "name" ] && continue
      if loaded_mod "$name"; then st=loaded; else st=NOT-loaded; fi
      printf "%-16s %-9s proc=%s\n" "$name" "$st" "${proc:--}"
      case "$proc" in ''|-|*) procs="$procs $proc" ;; esac
    done < "$MANIFEST"
  else
    echo "manifest missing: $MANIFEST"
  fi
  echo "--- panic sysctl ---"
  cat /proc/sys/kernel/panic /proc/sys/kernel/panic_on_oops 2>/dev/null || true
  if [ -r /proc/kpaniclog ]; then echo "--- /proc/kpaniclog ---"; head -20 /proc/kpaniclog 2>/dev/null; fi
  for p in $procs; do
    [ "$p" = "-" ] && continue
    if [ -r "/proc/$p" ]; then echo "--- /proc/$p ---"; head -10 "/proc/$p" 2>/dev/null; fi
  done
}
case "${1:-load}" in
  arm) arm_panic ;;
  load)
    if [ -n "${2:-}" ]; then load_named "$2"; else load_all; fi ;;
  status) show_status ;;
  *) echo "usage: runtime-loader.sh arm|load|status" >&2; exit 2 ;;
esac
