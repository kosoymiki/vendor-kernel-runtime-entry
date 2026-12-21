# damon_ctl — F-003 DAMON_RECLAIM control surface

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `damon_ctl` |
| version | `1.0.0` |
| status | deep entry |
| artifact sha256 | `49cf8d8dd2330de520964fc09e3b72c623d1404f6bcbd358436408caaa16cb9a` |
| gate | `tests/qemu_probe_gate.sh + tests/qemu_smp_stress_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

The vendor 5.10 kernel ships `CONFIG_DAMON_RECLAIM=y` with live sysfs parameters
under `/sys/module/damon_reclaim/parameters/`. `/proc/damon_ctl` drives those native
knobs (`min_age`, `aggr_interval`, `enabled`) through `filp_open`/`kernel_write` in
process context. No DAMON behavior is reimplemented; every write is counted and read
back.

## Control surface

```sh
echo "min_age 60000000" > /proc/damon_ctl
echo "aggr 5000000"      > /proc/damon_ctl
echo "enabled 1"         > /proc/damon_ctl
cat /proc/damon_ctl      # writes_ok / writes_fail / last_cmd / last_value / last_rc
echo 0 > /proc/damon_ctl # reset counters
```

## Build and gates

- build: `tools/build_unified_module.sh` (target `damon_ctl`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU probe + SMP stress PASS (`min_age` readback 60000000, `writes_fail=0`).
- Device (2026-12-21): `min_age 60000000` applied and restored to `120000000`,
  enabled write path ok (N unchanged), `writes_ok=3 writes_fail=0`;
  `tests/device_deep_test.sh damon_ctl` PASS.

## Limits

- Commands require a space separator; numbers are overflow-checked; values are
  validated by the native damon_reclaim store handlers.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).
