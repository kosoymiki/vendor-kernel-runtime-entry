# kbootstrap — runtime entry / CFI bridge / payload bus

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `kbootstrap` |
| version | `1.0.1` |
| status | stable probe |
| artifact sha256 | `5ee2d4c7f5f26072fe500706ac32ddee811e5fd5fd06c7edc82d04903bafca02` |
| gate | `tests/qemu_payload_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

Reference payload module for the vendor 5.10.236 ABI. It resolves `kallsyms_lookup_name`
through a temporary kprobe, allocates executable kernel memory (`module_alloc` +
`set_memory_x` + icache flush), runs a raw AArch64 payload and exposes `/proc/kbootstrap`.
The CFI/ABI bridge (`kbootstrap_cfi.c` + `kbootstrap_cfi_jt.S`) makes the vendor
`CONFIG_CFI_CLANG` loader accept the module: `__cfi_check` (a `bti jc; ret` stub),
`__cfi_jt_init_module` / `__cfi_jt_cleanup_module` in `.ref.text/.ref.data`, and
`__ubsan_handle_cfi_check_fail_abort`.

## Control surface

```sh
cat /proc/kbootstrap     # resolved symbols + payload_result=42
```

## Build and gates

- build: `tools/build_unified_module.sh` (target `kbootstrap`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU: `tests/qemu_payload_gate.sh` PASS (`payload_result=42`, `kallsyms_lookup_name`,
  `module_alloc`, `set_memory_x`, `sys_call_table` resolved).
- Hardware: the `__cfi_check` stub **must** start with `bti jc` — a bare `ret` caused a
  real `bad mode` BTI panic on device while QEMU TCG passed (fixed 2026-12-21).
- Every other module carries the same per-module CFI scaffolding.

## Limits

- The CFI bridge disables CFI checks for the module only (trusted code).
- **CFI canonical jump tables:** a kernel callback pointer passed from a module that the
  kernel calls indirectly (e.g. `delayed_work` timer `delayed_work_timer_fn`) must point
  at its jump-table stub (`<fn>.cfi_jt`, resolvable via kallsyms), never the raw function
  address — otherwise the kernel call site raises `CFI failure (target: ...)`. Module
  functions themselves are fine: the slowpath reaches the module `__cfi_check` no-op.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).

---

## Stage records (kept from earlier releases)

# Kernel module sources

> 🚧 **Active development** — part of a library that grows regularly. New
> modules, stages and target profiles land as they pass their QEMU gates;
> interfaces and evidence are updated together.

- `kbootstrap_core.c` — resolves symbols through `register_kprobe`, allocates
  executable kernel memory, runs a raw AArch64 payload, exposes
  `/proc/kbootstrap`. `KB_PROBE_PANIC` builds a panic probe; `KB_AUDIT_SCT`
  enables the reference syscall-table audit (device/profile-specific).
- `kbootstrap_cfi.c` + `kbootstrap_cfi_jt.S` — module-local CFI/ABI bridge
  expected by a `CONFIG_CFI_CLANG=y` vendor kernel (`cfi_init()` looks for
  `__cfi_check`, `__cfi_jt_init_module`, `__cfi_jt_cleanup_module`). The
  bridge is a security tradeoff: it disables CFI checks for this module; load
  only trusted code.
- `Makefile` — pass `KB_CFI=1` for CFI kernels, `KB_CFI=0` otherwise.

Artifact: `kbootstrap.ko` 1.0.0, sha256
`5ee2d4c7f5f26072fe500706ac32ddee811e5fd5fd06c7edc82d04903bafca02`, gated by
`tests/qemu_payload_gate.sh` (CFI bridge, kallsyms resolution, raw payload,
`/proc` surface).

The source is intentionally a reference, not a universal binary. The builder
adapts config, vermagic, symbol versions and `struct module` offsets.
