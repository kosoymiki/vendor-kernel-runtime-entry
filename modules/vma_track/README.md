# vma_track — F-002 VMA lifecycle observability

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `vma_track` |
| version | `1.0.0` |
| status | observability |
| artifact sha256 | `62b0ba26f8fa82b95683b9e5abf7614a7b19df9290efa1c308013dbfd228aefa` |
| gate | `tests/qemu_probe_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

Counts the VMA lifecycle entry points on 5.10 (`do_mmap`, `do_munmap`, `__do_munmap`,
`exit_mmap`) with kprobes and records the last mm/pid. No VMA behavior is changed.

## Control surface

```sh
cat /proc/vma_track       # do_mmap / do_munmap / exit_mmap counters + hooks
echo 0 > /proc/vma_track  # reset counters
```

## Build and gates

- build: `tools/build_unified_module.sh` (target `vma_track`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU probe + SMP stress PASS (`do_mmap` count increments under the forked stressor).
- Device (2026-12-21): hooks 1/1/1/1; `do_mmap=3390 do_munmap=3048 exit_mmap=42`,
  `unresolved=0`; `tests/device_deep_test.sh tracker:vma_track` PASS.

## Limits

- Observability only; the 7.4 `mm/vma.c` source rework is a source-port tier.
- `munmap` is counted via `__do_munmap` (vendor syscall path); both hooks are registered.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).
