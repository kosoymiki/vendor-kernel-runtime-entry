# sched_policy — F-006 deep entry: finish_task_switch policy

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `sched_policy` |
| version | `1.1.0` |
| status | deep entry |
| artifact sha256 | `29938c44f869d2071ed0b4c153bb54f0ffdc22b66bd4cb003fb485cffac85b51` |
| gate | `tests/qemu_probe_gate.sh + tests/qemu_smp_stress_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

sched_ext ops-decision layer (7.4 `struct sched_ext_ops`,
`kernel/sched/ext/internal.h:392`): the ops are pure decisions, so the
module ports the decision layer with its own rule table and projects
each decision onto a reachable vendor entry point:
- `select_cpu` — kprobe on `select_task_rq(p=x0, ...)` (`core.c:2558`):
  records the placement decision context; a rule's `cpu_hint` marks the
  task for the workqueue path. The hint is a recorded decision, never a
  placement — 5.10 has no DSQs to place into, and the counters say so.
- `enqueue` — kprobe on `wake_up_new_task(p=x0)` (`core.c:3593`):
  counts enqueues; matching tasks go to the workqueue.
- `dispatch` — kprobe on `finish_task_switch(prev=x0)`: counts
  dispatches and offers the outgoing task to the same workqueue.
The delayed work (20 ms self-poll, CFI jump-table timer stub
`delayed_work_timer_fn.cfi_jt`) applies `set_user_nice()` in sleepable
context only — never under the rq lock (`schedule_work()` there
deadlocks in `task_rq_lock`). Rules are comm-prefix -> {nice, cpu}.

## Control surface

```sh
echo "policy sh 10 cpu=2" > /proc/sched_policy   # prefix match + cpu decision hint
echo off            > /proc/sched_policy
echo 0              > /proc/sched_policy   # reset counters
cat /proc/sched_policy  # enabled / rules / select/enqueue/dispatch/applies counters / hooks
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
