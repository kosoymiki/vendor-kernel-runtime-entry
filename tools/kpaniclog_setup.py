#!/usr/bin/env python3
"""Pin a file on /data and configure kpaniclog to write panic dumps into its
physical extents.

The kernel module writes raw sectors (no filesystem) when the kernel panics, so
the extents must be stable and known in advance. FIEMAP gives the physical
offsets of the file inside its filesystem; on Android /data is dm-crypt, and
FIEMAP offsets are expressed on the same dm device, so writing through that
device keeps encryption consistent.

Usage (root):
    python3 tools/kpaniclog_setup.py --file /data/local/tmp/kpaniclog.bin --size-mb 2

Prints the configuration written to /proc/kpaniclog and the resulting status.
"""
import argparse
import fcntl
import os
import struct
import sys

FS_IOC_FIEMAP = 0xC020660B
FIEMAP_HEADER = struct.Struct("<QQIIII")          # start,len,flags,mapped,count,reserved
FIEMAP_EXTENT = struct.Struct("<QQQQQIIII")         # logical,physical,length,r64a,r64b,flags,reserved x3 (56 bytes)


def block_device_of(path: str) -> str:
    """major:minor of the block device backing the filesystem that holds path."""
    real = os.path.realpath(path)
    best = None
    with open("/proc/self/mountinfo", "r", encoding="utf-8") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) < 5:
                continue
            mountpoint = parts[4]
            if real == mountpoint or real.startswith(mountpoint.rstrip("/") + "/"):
                if best is None or len(mountpoint) > len(best[0]):
                    best = (mountpoint, parts[2])       # (mountpoint, major:minor)
    if not best:
        raise SystemExit(f"no mount for {real}")
    return best[1]


def fiemap(path: str, max_extents: int = 64):
    fd = os.open(path, os.O_RDONLY)
    try:
        length = os.fstat(fd).st_size
        buf = bytearray(FIEMAP_HEADER.size + FIEMAP_EXTENT.size * max_extents)
        FIEMAP_HEADER.pack_into(buf, 0, 0, length, 0, 0, max_extents, 0)
        fcntl.ioctl(fd, FS_IOC_FIEMAP, buf, True)
        mapped = FIEMAP_HEADER.unpack_from(buf, 0)[3]
        out = []
        for i in range(mapped):
            logical, physical, length = FIEMAP_EXTENT.unpack_from(
                buf, FIEMAP_HEADER.size + i * FIEMAP_EXTENT.size)[:3]
            out.append((physical, length))
        return out
    finally:
        os.close(fd)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--file", default="/data/local/tmp/kpaniclog.bin")
    ap.add_argument("--size-mb", type=int, default=2)
    ap.add_argument("--proc", default="/proc/kpaniclog")
    args = ap.parse_args()

    size = args.size_mb * 1024 * 1024
    if not os.path.exists(args.file):
        with open(args.file, "wb") as fh:
            fh.truncate(size)
    else:
        with open(args.file, "r+b") as fh:
            if os.path.getsize(args.file) < size:
                fh.truncate(size)
    fd = os.open(args.file, os.O_RDWR)
    try:
        os.posix_fallocate(fd, 0, size)
        # Written extents, not unwritten preallocations: f2fs FIEMAP reports
        # phys=0 for unwritten/compressed-cluster blocks, which would point
        # the raw panic writer at sector 0. Zero-fill forces real extents.
        zeros = b"\0" * 1048576
        remaining = size
        os.lseek(fd, 0, os.SEEK_SET)
        while remaining > 0:
            n = min(remaining, len(zeros))
            os.write(fd, zeros[:n])
            remaining -= n
        os.fsync(fd)
    finally:
        os.close(fd)

    dev = block_device_of(args.file)
    extents = fiemap(args.file)
    if not extents:
        print("FAIL: no physical extents", file=sys.stderr)
        return 1

    # merge contiguous extents and convert to 512-byte sectors
    merged = []
    for physical, length in extents:
        start = physical // 512
        sectors = length // 512
        if merged and merged[-1][0] + merged[-1][1] == start:
            merged[-1] = (merged[-1][0], merged[-1][1] + sectors)
        else:
            merged.append((start, sectors))
    merged = merged[:8]

    cfg = f"{dev}:" + ",".join(f"{s}:{n}" for s, n in merged)
    with open(args.proc, "w", encoding="utf-8") as fh:
        fh.write(cfg + "\n")
    print(f"file={args.file} size={size} dev={dev} extents={merged}")
    print(f"wrote {cfg} -> {args.proc}")
    with open(args.proc, "r", encoding="utf-8") as fh:
        print(fh.read().strip())
    return 0


if __name__ == "__main__":
    sys.exit(main())
