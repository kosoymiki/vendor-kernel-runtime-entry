# kpaniclog — persistent panic/oops capture

> Part of a library under **active development** — new modules and stages land as
> they pass their QEMU gates.

A kernel panic on this device reboots immediately (`panic_on_oops=1`) and
Android clears `dmesg` on the next boot, so the trace is lost. `ramoops` is
built in but points at an invalid physical region (no `/proc/iomem` entry, no
pstore registration), so `/sys/fs/pstore` stays empty.

`kpaniclog` registers a `kmsg_dump` notifier: on OOPS/PANIC/EMERG the kernel
hands it the printk buffer, and the module writes a header + the log with raw
bios to a block range configured by userspace. No filesystem and no sleeping
locks are used in the dump path.

## API

```sh
# major:minor:start_sector:sector_count[,start:sector_count...]
echo "254:0:2048:4096" > /proc/kpaniclog
cat /proc/kpaniclog        # configured / extents / dumps / last_reason / last_len / crc
echo none > /proc/kpaniclog
```

Header (little endian, 40 bytes): `magic[8]="KPLOG1\0\0"`, `version`,
`reason` (1 panic, 2 oops, 3 emerg), `len`, `crc32(payload)`, `ktime_ns`,
`seq`, `reserved`.

## Device deployment

> The KernelSU `su` shell has no `bash` on PATH; invoke scripts with the
> absolute interpreter: `su -c '/data/data/com.termux/files/usr/bin/bash <script>'`.


1. `python3 tools/kpaniclog_setup.py --file /data/local/tmp/kpaniclog.bin --size-mb 2`
   — allocates the file, reads its physical extents with FIEMAP and writes the
   configuration (the file's filesystem is on dm-crypt, so the extents are on
   the same dm device the module writes through).
2. `insmod kpaniclog.ko` (no text patching, no `allow_patch` needed).
3. After the next reboot: `python3 tools/kpaniclog_read.py --file ... --out /data/local/tmp/panic-last.log`
   — verifies magic/crc and saves the text.

## Safety

- The dump path allocates nothing (`GFP_ATOMIC` bios over a preallocated
  vmalloc buffer), takes no filesystem locks and writes whole sectors only.
- Writes are bounded by the configured sector count; a torn write is detected
  by the crc.
- The module never patches kernel text and has no `allow_patch` surface.
- Residual risk: a block device that does not complete I/O during panic can
  stall the panic path; the range is small (2 MB, at most 4 bios) and the
  device resets on panic anyway.

## Gate

`tests/qemu_kpaniclog_gate.sh` (stock Image, 512 MiB):

- loads the module, configures `/dev/ram0` (1:0) as the raw target;
- `echo writetest` writes a synthetic header+payload, the guest reads back
  `KPLOG1` and the payload from `/dev/ram0`;
- `echo c > /proc/sysrq-trigger` panics the guest, the serial log shows
  `kpaniclog: dump reason=1 len=... err=0` and the guest panics as expected.

Persistence across reboot is a property of the medium (eMMC on the device; RAM
disk in the gate), not of the write path, which the gate proves end to end.
