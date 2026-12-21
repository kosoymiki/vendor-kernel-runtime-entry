# memcg_track — F-005 memcontrol charge-path counters

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `memcg_track` |
| version | `1.0.0` |
| status | observability |
| artifact sha256 | `60cb619a6450c0fc8f8c20082a9cdce6901c8f8f6b2183d2285e0efdb2fd21b4` |
| gate | `tests/qemu_probe_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

Kprobes on the memcg charge path (`__mem_cgroup_charge`,
`__mem_cgroup_try_charge_swap`, `mem_cgroup_uncharge` when present) keep per-hook hit
counters and the last page/mm pointer.

## Control surface

```sh
cat /proc/memcg_track     # per-hook addr/hits/reg + last_page/last_mm
echo 0 > /proc/memcg_track
```

## Build and gates

- build: `tools/build_unified_module.sh` (target `memcg_track`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU probe + SMP stress PASS.
- Device (2026-12-21): `__mem_cgroup_charge` reg=1 (hits 20201 under load),
  `__mem_cgroup_try_charge_swap` reg=1; `mem_cgroup_uncharge` is absent on this kernel
  (`unresolved=1`, honest); `tests/device_deep_test.sh tracker:memcg_track` PASS.

## Limits

- The 5.10 vendor memcontrol path differs from 7.4 `memcontrol-v1.c`; counters are the
  measured baseline, not a semantic backport.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).
