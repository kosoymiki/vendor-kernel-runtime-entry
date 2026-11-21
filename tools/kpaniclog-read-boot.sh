#!/data/data/com.termux/files/usr/bin/bash
# Read the last captured panic (if any) and append it to a history file.
set -u
REPO=${REPO:-/data/data/com.termux/files/home/src/h2-runtime-entry}
PY=${PY:-/data/data/com.termux/files/usr/bin/python3}
FILE=${FILE:-/data/local/tmp/kpaniclog.bin}
OUT=${OUT:-/data/local/tmp/panic-last.log}
HIST=${HIST:-/data/local/tmp/panic-history.log}
exec >>/data/local/tmp/kpaniclog-read.log 2>&1
echo "=== $(date '+%F %T') read ==="
if "$PY" "$REPO/tools/kpaniclog_read.py" --file "$FILE" --out "$OUT"; then
	{ echo "=== $(date '+%F %T') ==="; cat "$OUT"; } >>"$HIST"
	echo "appended to $HIST"
else
	echo "no valid dump"
fi
