# sched_policy — F-006 deep entry: finish_task_switch policy

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `sched_policy` |
| version | `1.0.0` |
| status | deep entry |
| artifact sha256 | `e72e934890c8aad1a5b61067e1ed544a017e61b16b926393931c240e45f92e0d` |
| gate | `tests/qemu_probe_gate.sh + tests/qemu_smp_stress_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

5.10 has no sched_ext. `sched_policy` adds the runtime-entry equivalent: a kprobe on
`finish_task_switch` whose `prev` argument is `x0` (vendor `kernel/sched/core.c:3840`).
The handler runs under the rq lock: it only snapshots the policy under a spinlock and
pushes a `get_task_struct` reference into an 8-slot ring. A self-polling `delayed_work`
(20 ms, re-armed from process context while enabled) drains the ring and calls
`set_user_nice()` in sleepable context. The delayed-work timer callback uses the CFI
canonical jump-table stub `delayed_work_timer_fn.cfi_jt` — the raw function address is
rejected by the kernel call site with `CFI failure`. Calling `schedule_work()` from the
handler was tried and deadlocked (wake_up_worker -> try_to_wake_up -> same rq lock).

## Control surface

```sh
echo "policy sh 10" > /proc/sched_policy   # prefix match on prev->comm
echo off            > /proc/sched_policy
echo 0              > /proc/sched_policy   # reset counters
cat /proc/sched_policy  # enabled / comm / nice / seen / applies / dropped / pending / hook
```

## Build and gates

- build: `tools/build_unified_module.sh` (target `sched_policy`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU SMP stress PASS: `policy sh 10`, busy sh loops -> `seen=1470 applies=142
  dropped=0`, no crash, clean rmmod.
- Device (2026-12-21): policy write rc=0, `applies=15` (workqueue `set_user_nice` ran),
  off, rmmod clean; `tests/device_deep_test.sh sched_policy` PASS.

## Limits

- Disabled by default; matching is a comm prefix (`strncmp` length of the policy name).
- Ring overflow drops a switch and counts `dropped` (bounded 8 entries, 20 ms drain).
- Runtime-entry tier; sched_ext source port remains future work.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).
