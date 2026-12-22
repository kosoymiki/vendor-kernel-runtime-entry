# tcp_track — F-009 TCP connect/accept/rcv counters (TCP-AO baseline)

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `tcp_track` |
| version | `1.0.1` |
| status | observability |
| artifact sha256 | `5d65e2035983de7e69347d91fa1fe401a80522b0fe57c94c290dd1cb4d8ca639` |
| gate | `tests/qemu_probe_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

Kprobes on `tcp_v4_connect`, `inet_csk_accept`, `tcp_v4_do_rcv` and `tcp_md5_hash`
(absent on this kernel) count connection events and keep the last socket pointers. No
packets or decisions are altered.

## Control surface

```sh
cat /proc/tcp_track       # connects / accepts / rcvs / md5 + hooks + last sk
echo 0 > /proc/tcp_track
```

## Build and gates

- build: `tools/build_unified_module.sh` (target `tcp_track`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU probe + SMP stress PASS.
- Device (2026-12-21): localhost socket workload `connects=1 accepts=1 rcvs 2 -> 27`,
  hooks conn=1 accept=1 rcv=1; `tcp_md5_hash` unresolved=1 (honest absence);
  `tests/device_deep_test.sh tcp_track` PASS.

## Limits

- TCP-AO is a source-port tier; the counters are the measured baseline on 5.10.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).
