# KernelSU module package — unified growing base

> 🚧 **Active development** — part of a library that grows regularly. New
> modules, stages and target profiles land as they pass their QEMU gates;
> interfaces and evidence are updated together.

<p align="center">
  <img src="https://raw.githubusercontent.com/kosoymiki/vendor-kernel-runtime-entry/master/assets/module-package.svg" alt="Install path of module.zip on a KernelSU device: install, boot, verify, observe, rollback by reboot" width="100%">
</p>

`module.zip` is the **unified** package: every built module (`bin/*.ko`), the load
manifest (`bin/modules.manifest.tsv`) and the generated library index
(`bin/library.json`) are embedded in one KernelSU/ReSukiSU module (21 modules in
2.1.0). New modules join the same package — there is no second package.

Install with KernelSU/ReSukiSU:

```sh
ksud module install module.zip
# reboot
sh /data/adb/modules/h2-runtime-entry/runtime-loader.sh status
```

## Boot path

1. `post-fs-data.sh` runs `runtime-loader.sh arm`: backs up `panic_on_oops`, sets
   it to `0` (an Oops stays recoverable), loads `kpaniclog` first and runs the
   raw-bio writetest — on EIO (live UFS) the target is disarmed with `echo none`.
2. `service.sh` waits for `sys.boot_completed=1` and `/data/adb/ksud`, then runs
   `runtime-loader.sh load`, which loads the manifest in order via `ksud insmod`
   (which supplies the vermagic), polls health up to 2 s per module (10 × 0.2 s)
   instead of a fixed sleep, rolls back with `rmmod` on a failed health check, and
   prints a manifest-driven `status`.
3. The module is **not** unloaded at runtime; reboot is the safe rollback.

## What is loaded (manifest order)

| tier | modules | active by default? |
|---|---|---|
| panic capture | `kpaniclog` | armed first; capture target is fail-closed on EIO |
| base / probes | `kbootstrap`, `kpatch`, `scprobe` | probes load; `kpatch` patching is refused on SMP (`allow_smp=0`) |
| policy probes | `ktramp`, `vmscan_hook`, `mglru_probe` | text patching opt-in only (`allow_patch=0`, `allow_smp=0`); probes count |
| observability | `vma_track`, `alloc_tag`, `memcg_track`, `sched_track`, `lsm_track`, `tcp_track`, `iouring_track`, `syscall_track` | counters only |
| deep 7.4 entries | `vma_wrap`, `damon_ctl`, `landlock_mod`, `sched_policy`, `cachestat_mod` | **inert**: `vma_wrap attached=0`, `landlock_mod enforce=0`, `sched_policy enabled=0`, `damon_ctl`/`cachestat_mod` act only on writes |

Activate a deep entry explicitly after boot, for example:

```sh
cat /proc/vma_wrap          # attached=0 by default
cat /proc/landlock_mod      # enforce=0 target=(none)
cat /proc/sched_policy      # enabled=0
```

The packaged `.ko` files are valid only for the reference profile (vermagic,
`__versions`, struct offsets, CFI mode) — rebuild with `tools/adapt_kernel.sh`
for another kernel; never install a foreign binary.

The per-module hashes are pinned in `versions.json`; `tools/package_release.sh`
verifies every artifact and re-packages this module via
`BUILD=0 tools/build_unified_module.sh`.
