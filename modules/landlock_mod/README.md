# landlock_mod — F-008 deep entry: comm-scoped LSM allowlist

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `landlock_mod` |
| version | `1.0.1` |
| status | deep entry |
| artifact sha256 | `a9a802718580c4bfc4a06d95dba66d18da905cd0d633c7d89eb8029fe790ffa7` |
| gate | `tests/qemu_probe_gate.sh + tests/qemu_smp_stress_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

5.10 has no Landlock. This module adds a runtime entry: **kretprobes** on
`security_file_open` and `selinux_file_open` — the entry handler stores the `struct file *`,
the return handler checks the real return value (`regs[0]`) and overrides it with `-EACCES`
when the open succeeded outside the allowlist. A kprobe `post_handler` at function entry
sees arguments, not the return value, so a kretprobe is the only correct hook here.
Enforcement is comm-scoped, boundary-aware (`/a` matches `/a` and `/a/...`, not `/ab`),
inert without a target comm, and `/proc/landlock_mod` is always allowed for the target so
enforcement can be switched off from the same shell.

## Control surface

```sh
echo "allow /data/local/tmp/app" > /proc/landlock_mod
echo "target sh"                 > /proc/landlock_mod
echo "enforce 1"                 > /proc/landlock_mod
echo "enforce 0"                 > /proc/landlock_mod
echo clear                       > /proc/landlock_mod
cat /proc/landlock_mod           # enforce / target / seen / allowed / denied / hooks / allowlist
```
193:

## Build and gates

- build: `tools/build_unified_module.sh` (target `landlock_mod`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU SMP stress PASS (`LL_DENY_OK` + `LL_CTRL_OK`: target `cat` denied, control file
  readable; static busybox does not load shared libraries).
- Device (2026-12-21): `allowed=55 denied=21`; allowed path opens, denied path gets
  EACCES, `sh -c 'read x < deny'` denied when target=sh, `echo "enforce 0" >
  /proc/landlock_mod` succeeds while enforced (control exemption);
  `tests/device_deep_test.sh landlock_mod` PASS.

## Limits

- Dynamic executables open the linker config and libraries as their comm; the allowlist
  must cover their runtime directories (`/system`, `/apex`, `/linkerconfig`, Termux
  `$PREFIX`, `/proc`) or even an allowed target cannot start. The device test includes
  these prefixes.
- `d_path` needs `current->fs`; kernel threads have none — the handler refuses safely.
- Runtime-entry tier: the full `security/landlock/*` source port is a source-port tier.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).
