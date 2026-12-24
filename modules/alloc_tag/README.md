# alloc_tag — F-004 alloc_tag side-table accounting

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `alloc_tag` |
| version | `1.1.0` |
| status | observability |
| artifact sha256 | `0a8884a32843d5813299127d7e829089df81557bf4aba3338f8d0f653ceabded` |
| gate | `tests/qemu_probe_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

Runtime port of the 7.4 allocation-tagging semantics (`mm/alloc_tag.c`,
`include/linux/alloc_tag.h`): every allocation callsite gets a tag keyed by
its return address, with per-cpu `{bytes, calls}` counters (summed on
readback exactly like `alloc_tag_read`). `alloc_tag_add` becomes a kretprobe
on `__alloc_pages_nodemask` — bytes/calls are charged only on a successful
return. `alloc_tag_sub` becomes frees charged through a module-owned
page->tag reference table (the page_ext analogue) at every real free entry:
`__free_pages`, `__free_pages_ok`, `free_unref_page`,
`free_unref_page_commit`. Compiled-in ELF codetag sections are the upstream
*storage technique*, not the essence — the module owns its registry. No
allocation behavior is changed.

## Control surface

```sh
cat /proc/alloc_tag       # allocs/frees/full/unref/tags, live totals, top tags, orders, hooks
echo 0 > /proc/alloc_tag  # reset counters
```

## Build and gates

- build: `tools/build_unified_module.sh` (target `alloc_tag`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- alloc_tag gate: `tests/qemu_alloc_tag_gate.sh` (8 MiB mmap/touch/munmap: live_bytes rise + fall)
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
