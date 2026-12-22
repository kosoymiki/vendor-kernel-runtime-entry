# iouring_track — F-007 io_uring syscall counters

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `iouring_track` |
| version | `1.0.1` |
| status | observability |
| artifact sha256 | `bf72def5e34c5f4a451102a357fef6071462a5d6e7471072514f8d8d68d29768` |
| gate | `tests/qemu_probe_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

Kprobes on `__arm64_sys_io_uring_enter` and `__arm64_sys_io_uring_setup`; the syscall
arguments are read from the user `pt_regs` pointer in `x0` (fd=x0, to_submit=x1,
flags=x3 of the inner regs; setup entries=x0).

## Control surface

```sh
cat /proc/iouring_track   # enters / setups / sum_submit / last_* / hooks
echo 0 > /proc/iouring_track
```

## Build and gates

- build: `tools/build_unified_module.sh` (target `iouring_track`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU probe + SMP stress PASS (hooks enter=1 setup=1).
- Device (2026-12-21): hooks 1/1, `unresolved=0`, 0 hits (no io_uring users on device);
  `tests/device_deep_test.sh tracker:iouring_track` PASS.

## Limits

- 7.4 io_uring features (`zcrx`, `net`) are a source-port tier.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).
