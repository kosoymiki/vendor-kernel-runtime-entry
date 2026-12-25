# landlock_mod — F-008 deep entry: comm-scoped LSM allowlist

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `landlock_mod` |
| version | `1.1.0` |
| status | deep entry |
| artifact sha256 | `23de75f0f8179513d4a6b77955aa9dbd75730600e29c27266ac0132d64728d6b` |
| gate | `tests/qemu_probe_gate.sh + tests/qemu_smp_stress_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

Runtime port of the 7.4 Landlock semantics (`security/landlock/`,
`include/uapi/linux/landlock.h`): own **rulesets** (handled-access mask +
prefix rules granting fs rights) and **domains** bound to the calling
task via `restrict` (the unit's `restrict_me`: each bound ruleset becomes
the next layer). Enforcement at kretprobes on `security_file_open` and
`selinux_file_open` maps the open to fs rights
(EXECUTE/WRITE_FILE/READ_FILE/READ_DIR from `f_mode`) and requires every
layer to grant the right via the nearest covering prefix rule — the 7.4
layer-intersection decision. A miss overrides the return with `-EACCES`.
The legacy comm-scoped allowlist stays as the level-0 convenience form.
`/proc/landlock_mod` is always exempt. Creation/removal rights
(MAKE_*/REMOVE_*/TRUNCATE/REFER...) are stored in rulesets and reported
in readback; their vendor LSM callbacks are not stable symbols, so the
decision layer is complete while open-derived rights are the enforced
subset — stated in the module header, not hidden.

## Control surface

```sh
# Landlock form (rights are 7.4 LANDLOCK_ACCESS_FS_* bit values):
echo "create 13"                  > /proc/landlock_mod   # handled=EXECUTE|WRITE_FILE|READ_FILE
echo "add 1 /tmp 4"               > /proc/landlock_mod   # rule: /tmp grants READ_FILE
echo "restrict 1"                 > /proc/landlock_mod   # bind ruleset as next layer (this task)
# legacy level-0 form:
echo "allow /data/local/tmp/app" > /proc/landlock_mod
echo "target sh"                 > /proc/landlock_mod
echo "enforce 1"                 > /proc/landlock_mod
echo clear                       > /proc/landlock_mod
cat /proc/landlock_mod           # counters / rulesets / domains / allowlist / hooks
```
193:

## Build and gates

- build: `tools/build_unified_module.sh` (target `landlock_mod`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- landlock gate: `tests/qemu_landlock_gate.sh` (create/add/restrict + allowed/denied/control opens)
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
