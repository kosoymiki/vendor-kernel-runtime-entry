# alloc_tag — F-004 alloc_tag side-table accounting

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `alloc_tag` |
| version | `1.0.0` |
| status | observability |
| artifact sha256 | `e400972b4c7709f3d2f336ded6c033e0e418fc03802be93cfe35031574aef3cf` |
| gate | `tests/qemu_probe_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

Kprobes on `__alloc_pages_nodemask` (fallback `__alloc_pages`) and `__free_pages` hash
the caller return address into a 64-slot side table (allocs/frees per slot) and keep an
order histogram for orders 0..10. No allocation behavior is changed.

## Control surface

```sh
cat /proc/alloc_tag       # allocs/frees, last_lr/order, slots, orders, top_slot
echo 0 > /proc/alloc_tag  # reset counters
```

## Build and gates

- build: `tools/build_unified_module.sh` (target `alloc_tag`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU probe + SMP stress PASS.
- Device (2026-12-21): hooks alloc=1 free=1, `unresolved=0`; `dd` 32 MiB moved
  `allocs 18227 -> 97581`; `tests/device_deep_test.sh alloc_tag` PASS.

## Limits

- Side-table accounting: the 7.4 page_ext alloc_tag storage is a source-port tier.
- Slot collisions are expected (`(lr>>4 ^ lr>>12) & 63`) and shown as per-slot counts.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).
