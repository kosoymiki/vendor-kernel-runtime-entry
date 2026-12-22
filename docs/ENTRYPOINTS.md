# Entry-point matrix (evidence-backed)

This matrix is the result of the runtime audit on the reference vendor kernel
(`5.10.236-android12-9-o-g27a48ef6c082`). “Open” means we proved it in QEMU on
the exact stock Image; it is not a claim for every kernel.

| mechanism | needs | state | what it gives | evidence |
|---|---|---|---|---|
| LKM + CFI bridge | `MODULES=y`, unsigned allowed | **proven** | module code executes; init/exit and module callbacks | panic probe + payload `/proc/kbootstrap`, payload_result=42 |
| kprobe / kretprobe | `KPROBES=y` | **proven** | resolve non-exported symbols; observe/modify `get_scan_count` args | `mglru_probe` registered 6/6, hits 426; kretprobe changed=305 |
| text patch | `aarch64_insn_patch_text_nosync` + W^X | **proven in QEMU (single CPU)** | replace a live function and restore | `kpatch`: getpid 114 → patched 0 → restored 118 |
| trampoline | patcher + `module_alloc`/`set_memory_x` | **proven in QEMU (single CPU)** | replace a whole function body and still call the original | `ktramp`: `calls=113`, `pgscan_file=6084`, restore `patched=0` |
| raw payload | `module_alloc` + `set_memory_x` + flush | **proven** | execute trusted AArch64 code | `payload_result=42` |
| kallsyms via kprobe | `KPROBES`, kallsyms | **proven** | resolve `kallsyms_lookup_name`, module_alloc, set_memory_x, sys_call_table | `/proc/kbootstrap` addresses |
| procfs/sysfs control | `proc_create`/module params | **proven** | status/control surface | `/proc/kbootstrap`, `/proc/kpatch`, `/proc/mglru_probe` |
| kretprobe return override | `KPROBES=y` | **proven** | entry handler stores args, return handler reads/edits `x0` | `landlock_mod` LSM allowlist (device `allowed=55 denied=21`) |
| CFI canonical jump-table stub | `CONFIG_CFI_CLANG` | **proven** | kernel callback pointers from a module must use `<fn>.cfi_jt` | `sched_policy` `delayed_work_timer_fn.cfi_jt` (QEMU SMP `applies=142`) |
| SMP stress gate | QEMU MTTCG | **proven** | 4 vCPU forked mmap/open/sched stressor + crash-signature scan | 20/20 modules PASS (19/19 at the 2026-12-21 review, where it caught 5 defects) |
| BPF | `BPF_SYSCALL/EVENTS/JIT` | **observe only** | tracing/observability; verifier limits | config only; no arbitrary-code claim |
| ftrace function tracer | `FUNCTION_TRACER/DYNAMIC_FTRACE` | **closed** | — | config absent |
| livepatch | `LIVEPATCH` | **closed** | — | config absent |
| kexec / devmem / multikernel | their configs | **closed** | — | config `n` |

## What the CFI bridge actually solves

Vendor kernel: clang 12.0.5 + LTO + `CONFIG_CFI_CLANG=y`. The module is built
with clang 21 without LTO. It still loads and runs because:

1. `__cfi_check: ret` + `__cfi_jt_init_module`/`__cfi_jt_cleanup_module` +
   `bti c; b init_module` match what `cfi_init()` looks for
   (`kernel/module.c:4530-4545`);
2. `__versions` carries real CRCs from the running `Image`;
3. `struct module` init/exit relocations are patched to the vendor offsets;
4. `SHN_XINDEX` is fixed before load.

CFI no longer blocks “not in 5.10” at the loading layer: module code, kprobe
callbacks and patched functions are callable. **But** the bridge disables CFI
checks **for this module**; it is not a kernel-wide CFI disable. Treat module
code as trusted.

## Text patch: what is proven and what is not

`kpatch` (QEMU, exact Image) saved the first two instructions of
`__arm64_sys_getpid`, wrote `mov w0,#0; ret` with
`aarch64_insn_patch_text_nosync`, verified `getpid()==0`, then restored the
original instructions and got `118`.

This proves arbitrary function replacement + rollback is possible. It does
**not** prove SMP-safe patching:

- `aarch64_insn_patch_text_nosync` does not stop other CPUs;
- the probe used single-CPU QEMU;
- on a live SMP device use `aarch64_insn_patch_text`/stop_machine and verify
  under load;
- a wrong patch can panic/corrupt; keep the restore path; never rmmod before
  restore.

## Trampoline: what is proven and what is not

`ktramp` (QEMU, exact Image) copies the first **7 instructions** of
`get_scan_count` into an executable page allocated with `module_alloc`, appends
a branch back to `target + 28`, patches the function entry with `b wrap`, and
lets the wrapper call the trampoline — so the original code still runs while the
module observes and can adjust `nr[]`.

Measured under **real reclaim** (ext4 file through `loop0` + 345 MiB anonymous
pressure, see `docs/MEASURING-RECLAIM.md`), Stage G gate: cold cache
`seq=123`, `ttl=2`, branch 7 (121 full-scan decisions); forced young `y80`
branch 6, 51.0%; forced distance `t5` branch 1, 100%; forced old/young
evictions branches 8/9 (51.1%); real refault branch 2, `tdist=848`; then
`patched=0`, `rmmod_rc=0`, `proc_gone`, `module_gone`. `vmscan_hook` adds a
custom `shrink_lruvec` (`calls=34`, `scans=8209`, `pgscan=8196`).

Limits:

- the QEMU gate is single-CPU; the module prefers `aarch64_insn_patch_text`
  (stop_machine) when the symbol resolves, and falls back to `_nosync`;
- the branch must be within ±128 MiB (checked; `-ERANGE` otherwise);
- the copied prologue must not contain PC-relative instructions that break when
  relocated — checked per target, not in general;
- the policy is a runtime decision model at `get_scan_count`; a custom reclaim
  path is built from `kpatch` (function body), `ktramp` (trampoline) and
  kprobe hooks, not from a vmscan rebuild.

## Compatibility layer: no vmscan rebuild

The three base modules are the compatibility layer, not just probes:

| module | compatibility problem it solves |
|---|---|
| `kbootstrap` | vendor CFI runtime, kallsyms resolution, vermagic/MODVERSIONS, `this_module` init/exit relocations |
| `kpatch` | replace any reachable function body, verify, restore; SMP via `aarch64_insn_patch_text` |
| `ktramp` | full-function trampoline that still calls the original, with a policy hook on `nr[]` |
| `vmscan_hook` | replaces `shrink_lruvec` with a module function that calls the kernel list scanners (custom reclaim path) |

vmscan entry points are reachable without rebuilding it: kprobes observe
`shrink_node`, `shrink_node_memcgs`, `get_scan_count`, `page_referenced`,
`shrink_slab`, `do_try_to_free_pages`, `workingset_eviction/refault`,
`mark_page_accessed` (mglru_probe registers 6/6 and reports `reg=1 err=0`);
`ktramp` replaces `get_scan_count` and calls the copied prologue. A custom
reclaim policy is a composition of these hooks plus side tables — which is
exactly what Stage E does.

## MGLRU: probe, not parity

`mglru_probe` is Stage A/B: reclaim-path kprobes + `shrink_node` priority
policy (mode 5). Observed QEMU: mode 0 `get_scan_count=54`, `pgscan_file=1428`;
mode 5 `get_scan_count=84`, `pgscan_file=4478`, `changed=55/phits=84`
(`gt0=55`, `zero=84`). Stage E is in `ktramp` 1.1.0: per-memcg generation,
shadow refault distance, young/cold tiering. This is still not full 7.4 MGLRU:
5.10 has no `gen_lru` fields; the explicit gap list is in
[`BACKPORT-7.4.md`](BACKPORT-7.4.md) and [`MGLRU-STAGE-E.md`](MGLRU-STAGE-E.md).

## How this maps to backports

- replace a function body: text patch/trampoline (proven in QEMU);
- observe/patch arguments: kprobe/kretprobe (proven);
- run new code: raw payload (proven);
- resolve symbols: kprobe (proven);
- control: procfs/module params (proven).

The remaining work for 7.4 functionality is the **actual implementation** and
ABI mapping, not the loading mechanism.

## Deep 7.4 entry points and return-value hooks (2026-12-21)

The runtime entry also covers five "deep" F rows. Each module is inert by default and
activates only through its `/proc` surface; full review in
[`CODE-REVIEW-20261221.md`](CODE-REVIEW-20261221.md).

| F row | module | entry point | mechanism | verified |
|---|---|---|---|---|
| F-002 | `vma_wrap` | kretprobe `do_mmap` | entry args + return into a 64-slot shadow ring (per-slot seqlock) | QEMU SMP PASS; device `wraps=1793` |
| F-003 | `damon_ctl` | `/proc/damon_ctl` | all 21 native `damon_reclaim` sysfs params via `filp_open`/`kernel_write` | device `params=21 rw=15 ro=6`, `writes_ok=6 reads_ok=2` |
| F-006 | `sched_policy` | kprobe `finish_task_switch` (`prev`=x0) | 8-slot task-ref ring + self-polling `delayed_work` → `set_user_nice`; timer via `delayed_work_timer_fn.cfi_jt` | QEMU SMP `applies=142`; device `applies=15` |
| F-008 | `landlock_mod` | kretprobe `security_file_open` + `selinux_file_open` | return override to `-EACCES` for a target comm outside a boundary-aware prefix allowlist; `/proc/landlock_mod` exempt | device `allowed=55 denied=21`, scoped-sh deny |
| F-011 | `cachestat_mod` | `/proc/cachestat_mod` | full 7.4 `filemap_cachestat` port + `cs_xas_get_order` + `workingset_test_recent` (hugetlbfs `-EOPNOTSUPP`) | QEMU `nr_cache=4096 nr_dirty=1 nr_evicted=4096`; device PASS | |
| F-014 | `tcp_md5` | 8 stop_machine prologue trampolines + netfilter `NF_INET_LOCAL_IN` | own RFC 2385 MD5SIG backport (7.4 port) at `CONFIG_TCP_MD5SIG=n`; `/proc/tcp_md5` key table, inert until `enable` | QEMU gate PASS; device `fails=0 tx_signed=19 rx_ok=20 rx_bad=2` (IPv4/MD5 only) |

Return-value override needs a **kretprobe**: a kprobe `post_handler` at function entry
runs after the first instruction and still sees the arguments (`x0` = `struct file *`),
not the return value. Kernel callback pointers passed from a module (e.g. a timer
function) must be the CFI canonical jump-table stub `<fn>.cfi_jt`, not the raw function
address — the kernel call site range-checks the pointer and panics with
`CFI failure` otherwise (documented in the vendor `__queue_delayed_work`).

Gate tooling added with the deep entries: `tests/qemu_smp_stress_gate.sh` (4 vCPU
MTTCG, `tests/stress_guest.c`), `tests/device_deep_test.sh` (one module per call with
synced breadcrumbs), `tests/run_qemu_gates.sh`, `tools/audit_hook_safety.mjs` (static
hook-safety linter; `files=22 violations=0`).
