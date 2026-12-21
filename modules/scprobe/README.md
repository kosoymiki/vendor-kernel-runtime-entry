# scprobe — scan_control offset probe (diagnostic)

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `scprobe` |
| version | `1.0.0` |
| status | probe |
| artifact sha256 | `045b4e59c3ece136fcceaf43296c6c8391f2f302a05454378cab6e6011dfd81e` |
| gate | `tests/qemu_probe_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

Kprobes `shrink_node` and prints `struct scan_control` fields at entry (6 times, then
silent) so the offsets used by `ktramp`/`mglru_probe`/`vmscan_hook` are observed on the
target instead of assumed: `priority` at `0x2b`, `reclaim_idx` at `0x2c`,
`nr_to_reclaim 0x00`, `bits 0x28`, `gfp_mask 0x30`, `nr_scanned 0x38`, `nr_reclaimed 0x40`.

## Control surface

```sh
# insmod scprobe.ko; run reclaim; then:
dmesg | grep scprobe
# scprobe: sc=... o2a=0 p2b=12 r2c=0 x2d=0 scan38=0 recl40=0 to0=2047 gfp30=3264
```

## Build and gates

- build: `tools/build_unified_module.sh` (target `scprobe`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU probe gate PASS; device reload PASS (`tests/device_deep_test.sh old_mglru`
  covers the same kprobe path; scprobe has no /proc file and prints at most 6 lines).

## Limits

- Diagnostic module, not a release artifact; it prints only 6 samples and does nothing
  afterwards.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).

---

## Stage records (kept from earlier releases)

# scprobe — scan_control offset probe (diagnostic)

> Part of a library under **active development**. This is a diagnostic module,
> not a release artifact.

Kprobes `shrink_node` and prints `struct scan_control` bytes at entry, so the
offsets used by `ktramp`/`mglru_probe`/`vmscan_hook` are observed on the target
instead of assumed.

```
insmod scprobe.ko
# run reclaim, then:
dmesg | grep scprobe
# scprobe: sc=... o2a=0 p2b=12 r2c=0 x2d=0 scan38=0 recl40=0 to0=2047 gfp30=3264
```

`p2b` is `priority` (12→11→10→9); `r2c` is `reclaim_idx`. See
[`docs/OFFSETS.md`](../../docs/OFFSETS.md).
