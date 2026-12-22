# syscall_track — F-011 7.4 syscall wrapper inventory

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `syscall_track` |
| version | `1.1.0` |
| status | observability |
| artifact sha256 | `b64541515e50fc0a2b256ffeb2dee21625b8eafaeb22e42fddf90c9cbac7b002` |
| gate | `tests/qemu_probe_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

Resolves the 7.4 syscall wrappers on the vendor kernel and registers kprobes on those
that exist, keeping per-syscall address/hits. Absences are reported honestly.

## Control surface

```sh
cat /proc/syscall_track   # present / addr / hits / reg per syscall
echo 0 > /proc/syscall_track
```

## Build and gates

- build: `tools/build_unified_module.sh` (target `syscall_track`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU probe + SMP stress PASS.
- Device (2026-12-21): `__arm64_sys_io_uring_enter` present+reg=1; `cachestat`,
  `epoll_pwait2`, `futex_waitv`, `mseal`, `map_shadow_stack`, `landlock_create_ruleset`,
  `set_mempolicy_home_node` absent (`unresolved=7`, honest); device test PASS.

## Limits

- The native arm64 sys_call_table has 449 entries (measured), so slot 451 cannot be
  table-patched; `cachestat_mod` provides the procfs entry instead.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).
