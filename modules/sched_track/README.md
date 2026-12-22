# sched_track — F-006 scheduler switch counters (sched_ext baseline)

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `sched_track` |
| version | `1.0.1` |
| status | observability |
| artifact sha256 | `5ef7443414c4d4f660703dd7f0c463d6fc79cc0bb3c84dae4919a2bc985bb69e` |
| gate | `tests/qemu_probe_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

Kprobes on `finish_task_switch` (the first argument `prev` is `x0` on the vendor
5.10 signature `static struct rq *finish_task_switch(struct task_struct *prev)`) and
`__schedule`; keeps switch counters and the last outgoing task pointer/comm.

## Control surface

```sh
cat /proc/sched_track     # finish_switch / schedule counters, last_prev/last_comm, hooks
echo 0 > /proc/sched_track
```

## Build and gates

- build: `tools/build_unified_module.sh` (target `sched_track`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU probe + SMP stress PASS (`finish_switch` increments under busy sh loops).
- Device (2026-12-21): `finish_switch=10626 schedule=10394`, `last_prev` valid pointer,
  `last_comm=swapper/2`; `tests/device_deep_test.sh tracker:sched_track` PASS.

## Limits

- `/sys/kernel/sched_ext` is absent on 5.10; this is the measured baseline for a future
  sched_ext source port.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).
