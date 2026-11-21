#!/usr/bin/env python3
"""Read a kpaniclog dump from the pinned file and save the text.

The header is the same struct the module writes:
  magic[8]="KPLOG1\\0\\0", version, reason, len, crc32, ktime_ns, seq, reserved

Usage:
    python3 tools/kpaniclog_read.py --file /data/local/tmp/kpaniclog.bin \
        --out /data/local/tmp/panic-last.log
Exit codes: 0 = dump found and valid, 1 = no dump, 2 = corrupt.
"""
import argparse
import binascii
import struct
import sys

HDR = struct.Struct("<8sIIIIQII")
REASONS = {1: "panic", 2: "oops", 3: "emerg", 4: "shutdown"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", default="/data/local/tmp/kpaniclog.bin")
    ap.add_argument("--out", default="/data/local/tmp/panic-last.log")
    args = ap.parse_args()

    with open(args.file, "rb") as fh:
        head = fh.read(HDR.size)
        if len(head) < HDR.size:
            print("no dump: short header")
            return 1
        magic, version, reason, length, crc, ktime, seq, _ = HDR.unpack(head)
        if not magic.startswith(b"KPLOG1"):
            print(f"no dump: magic={magic!r}")
            return 1
        payload = fh.read(length)
    if len(payload) != length:
        print(f"corrupt: payload {len(payload)} != header {length}")
        return 2
    calc = binascii.crc32(payload) & 0xFFFFFFFF
    if calc != crc:
        print(f"corrupt: crc {calc:08x} != {crc:08x}")
        return 2
    text = payload.decode("utf-8", "replace")
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(text)
    print(f"dump reason={REASONS.get(reason, reason)} seq={seq} len={length} "
          f"ktime_ns={ktime} -> {args.out}")
    print("first line:", text.splitlines()[0] if text else "(empty)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
