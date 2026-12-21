# lsm_track — F-008 LSM hook counters (Landlock baseline)

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `lsm_track` |
| version | `1.0.0` |
| status | observability |
| artifact sha256 | `49951e0ad07d6e6be08230f44e93b2ef6aea52e22396e2b4ebc1362bfac498c7` |
| gate | `tests/qemu_probe_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

Kprobes on `security_file_open`, `security_inode_permission` and the SELinux
implementations (`selinux_file_open`, `selinux_inode_permission`), which carry the real
decisions on this LTO kernel; counts invocations and last args.

## Control surface

```sh
cat /proc/lsm_track       # file_open / inode_permission counters + hooks + last args
echo 0 > /proc/lsm_track
```

## Build and gates

- build: `tools/build_unified_module.sh` (target `lsm_track`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU probe + SMP stress PASS.
- Device (2026-12-21): hooks file=1 ino=1 selfile=1 selino=1; `file_open=486
  inode_permission=15399`, `last_mask=36`; `tests/device_deep_test.sh tracker:lsm_track`
  PASS.

## Limits

- Generic `security_*` copies can be LTO-cold on this kernel; SELinux hooks are hooked
  as well and counted identically.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).
