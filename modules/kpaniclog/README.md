# kpaniclog — persistent panic/oops capture

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `kpaniclog` |
| version | `1.0.0` |
| status | experimental |
| artifact sha256 | `f98ddf6bf12708b109cb25ad30b0e9e1f2b877c810e709f7bbc1ede80b6f2762` |
| gate | `tests/qemu_probe_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

Registers a `kmsg_dump` notifier. On OOPS/PANIC/EMERG the kernel hands over the tail of
the printk buffer; the module copies it (bounded 256 KiB) together with a 40-byte header
(magic `KPLOG1`, reason, len, crc32, ktime, seq) into a vmalloc buffer and writes it with
raw bios to a block range configured by userspace. No filesystem and no sleeping locks are
used in the dump path.

## Control surface

```sh
# major:minor:start_sector:sector_count[,start:sector_count...]
echo "254:70:362222024:3640,362315776:456" > /proc/kpaniclog
cat /proc/kpaniclog        # configured / extents / dumps / last_reason / last_len / crc
echo writetest > /proc/kpaniclog   # normal-context write proof
echo none > /proc/kpaniclog        # unconfigured (fail closed)
```

## Build and gates

- build: `tools/build_unified_module.sh` (target `kpaniclog`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU: `tests/qemu_probe_gate.sh` PASS (load + `/proc/kpaniclog` readable);
  `tests/qemu_smp_stress_gate.sh` PASS.
- Device (2026-12-21): reload PASS (`configured=0 extents=0 dumps=0`), `tests/device_deep_test.sh old_kpaniclog`.
- Live UFS: the raw-bio `writetest` returns EIO (`last_err=-5`) because the pinned blocks
  are filesystem-owned; the unified loader runs the writetest and disarms the target
  (`echo none`) on any error, so a panic dump can never stall the reset path.

## Limits

- On this device `pstore` has no dmesg zone (`ramoops record_size=0`), so clean panics
  are captured through OEM `SYSTEM_LAST_KMSG.txt` + `minidump.bin` and the userspace
  forensic watcher; `kpaniclog` is the configurable in-kernel path for targets whose
  block layer accepts the raw write.
- Write handlers return the original count; buffers are local per read call.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).

---

## Stage records (kept from earlier releases)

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
