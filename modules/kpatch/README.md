# kpatch — text-patch probe

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `kpatch` |
| version | `1.0.4` |
| status | probe |
| artifact sha256 | `2e6acd5809e0b8c595389b9132ce5cdfc6b85bb345f64befef1ad527ff8aa723` |
| gate | `tests/qemu_probe_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

Proves the entry can replace a live kernel function body and restore it: resolves
`aarch64_insn_patch_text_nosync` and `__arm64_sys_getpid` through kprobe, saves the first
two instructions, patches them to `mov w0,#0; ret` on `/proc/kpatch` write `1`, then
restores them on write `0`.

## Control surface

```sh
cat /proc/kpatch          # target, patched, orig0/orig1, cur0
echo 1 > /proc/kpatch     # patch  (refused with -EPERM on SMP unless allow_smp=1)
echo 0 > /proc/kpatch     # restore (always allowed)
```

## Build and gates

- build: `tools/build_unified_module.sh` (target `kpatch`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU probe gate PASS (`getpid 114 -> 0 -> 118`); SMP stress gate PASS with
  `*_GUARD_OK` (write returns EPERM, `patched=0`).
- Device: `tests/device_deep_test.sh old_kpatch` PASS — SMP patch refused (rc=1,
  `patched=0`), module reloaded with defaults.

## Limits

- `allow_smp=0` default: the two-step `nosync` patch is refused when
  `num_online_cpus() > 1`; it is a single-CPU QEMU probe, not a device patch framework.
- Write handler returns the original count so busybox `full_write` never retries half
  lines into the buffer.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).

---

## Stage records (kept from earlier releases)

## Safety

`aarch64_insn_patch_text_nosync` does not stop other CPUs. It is used here on a
single-CPU QEMU. On a live SMP device use a stop_machine/text-patch API and
verify under load; do not load this probe on a device as-is. A wrong patch can
panic or corrupt execution. Keep a restore path; never rmmod a module whose
text patch was not restored.

## Build (reference profile)

```sh
KB_MODULE_SRC=$PWD/modules/kpatch KB_MODNAME=kpatch \
  tools/adapt_kernel.sh --profile profiles/rmx3709-5.10.236/profile.env
```
