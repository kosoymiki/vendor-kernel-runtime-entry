# vma_wrap — F-002 deep entry: do_mmap kretprobe shadow VMA table

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `vma_wrap` |
| version | `1.0.1` |
| status | deep entry |
| artifact sha256 | `2fec9349b6d2bc1e316cefd8402c2a3d9ac7f918347de15a9f7aeecf31886bf7` |
| gate | `tests/qemu_probe_gate.sh + tests/qemu_smp_stress_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

The first version patched `do_mmap` with a copied-prologue trampoline
(`aarch64_insn_patch_text`). It passed a 1-CPU QEMU gate and hard-hung the real SMP
device on attach, leaving no trace. The entry point was redesigned: a **kretprobe** on
`do_mmap` — `kr_entry` captures `(file, addr, len, prot, flags)` from the argument
registers, `kr_ret` records the returned address. Zero text patching, reversible
unregister, 64-slot shadow ring with atomic slot claim and per-slot seqlock so the
reader never sees a torn entry.

## Control surface

```sh
# load with allow_patch=1 to allow attaching the return probe
cat /proc/vma_wrap        # attached / wraps / errors / target + recent shadow entries
echo 1 > /proc/vma_wrap   # attach   (requires allow_patch=1, else -EPERM)
echo 0 > /proc/vma_wrap   # detach + reset
```
`do_mmap(file=x0, addr=x1, len=x2, prot=x3, flags=x4, pgoff=x5, ...)` on 5.10
(`mm/mmap.c:1476`).

## Build and gates

- build: `tools/build_unified_module.sh` (target `vma_wrap`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU probe + SMP stress PASS (`wraps=[1-9]` with the forked mmap stressor).
- Device (2026-12-21): attach rc=0 with `wraps=1793`, coherent shadow entries, detach
  clean, rmmod clean; `tests/device_deep_test.sh vma_wrap` PASS.

## Limits

- Runtime-entry tier: the full 7.4 `mm/vma.c` source rework is a source-port tier.
- Shadow slots collide by design (64-slot ring); `wraps` is the total count.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).
