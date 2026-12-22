# cachestat_mod — F-011 deep entry: cachestat range accounting

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `cachestat_mod` |
| version | `1.1.0` |
| status | deep entry |
| artifact sha256 | `fe55810494edfec65de54bdb62fdbbda7f4e15947921c4c633e08cbe55cfb1dd` |
| gate | `tests/qemu_probe_gate.sh + tests/qemu_smp_stress_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

The 7.4 `cachestat(2)` syscall is slot 451; the native arm64 `sys_call_table` has 449
entries (measured from the Image kallsyms next-symbol gap), so the slot cannot be patched.
`/proc/cachestat_mod` provides the same accounting through the real 7.4 semantics: query a
file range by path and count present / uptodate / dirty / writeback pages with
`pagecache_get_page(mapping, index, 0, 0)` (the out-of-line body of the inline
`find_get_page`, which is absent from kallsyms) and the kernel's `PageUptodate` /
`PageDirty` / `PageWriteback` accessors.

## Control surface

```sh
echo "/path/to/file 0 8" > /proc/cachestat_mod   # path start_nr nr_pages (nr <= 65536)
cat /proc/cachestat_mod  # queries_ok/fail, last_path, rc, present/uptodate/dirty/writeback
echo 0 > /proc/cachestat_mod                     # reset results
```

## Build and gates

- build: `tools/build_unified_module.sh` (target `cachestat_mod`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU SMP stress PASS (`queries_ok=1`).
- Device (2026-12-21): `pagecache_get_page=0xffffffea23e08a10`, query of a cached 8-page
  file -> `present=8 uptodate=8 dirty=0 writeback=0`; `tests/device_deep_test.sh
  cachestat_mod` PASS.

## Limits

- Slot 451 is out of bounds — table patching is not attempted, and `/proc` reports this
  boundary explicitly.
- Query cap 65536 pages; parsers are overflow-checked; results are snapshotted under a
  spinlock and writers serialised by a mutex.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).
