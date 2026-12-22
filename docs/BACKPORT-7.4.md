# Backporting 7.4 functionality: measured delta and staged map

Scope: runtime backport of newer-kernel functionality into a vendor 5.10
kernel via the entry/payload bus. **CVE point-fixes are out of scope.**

## Provenance (observed 2026-11-10)

- latest stable: **7.3.3**; latest mainline/beta: **7.4-rc2**.
- tarball: `https://git.kernel.org/torvalds/t/linux-7.4-rc2.tar.gz`
  sha256 `010063d5fc7bb3a5f1fb116cff45abe4977e8a8205b7841773505680c7a014bb`
  (274,397,238 B); tag commit `7475ea8b58616b33c04afb976cf0fbaad9dd63fb`.
- `Makefile`: `7.4.0-rc2`, name “Baby Opossum Posse”.
- vendor: `5.10.236`, git `0fd25ffc…`.

## Measured file-to-file delta

| metric | value |
|---|---:|
| vendor text files / LOC | 68,635 / 30,956,509 |
| 7.4-rc2 text files / LOC | 97,345 / 44,559,671 |
| LOC delta | **+13,603,162 (+43.9%)** |
| union paths | 111,989 |
| added / removed / modified / identical | 43,291 / 14,639 / 40,388 / 13,671 |
| line diff (source-filtered) | **+20,760,506 / −7,399,473** across 95,171 files |
| Kconfig symbols | 19,229 → 22,149 (**+6,004 / −3,084**) |
| new syscalls | **31** |

Manifest: `delta-manifest.tsv.gz` (every path + status + sizes); per-file line
delta: `file-line-delta.tsv.gz` (95,171 rows). The generator scripts are in
`tools/delta/`; the large generated map files are not committed here.

## Top-level delta (measured)

| top | +files | −files | ~files | line+ | line− |
|---|---:|---:|---:|---:|---:|
| drivers | 14,250 | 6,029 | 19,363 | 12,281,126 | 4,376,244 |
| arch | 7,767 | 4,876 | 7,263 | 2,188,509 | 926,903 |
| Documentation | 8,704 | 566 | 1,777 | 1,160,913 | 114,988 |
| tools | 6,294 | 893 | 2,567 | 1,929,993 | 334,005 |
| include | 1,936 | 1,016 | 3,051 | 595,467 | 244,139 |
| sound | 998 | 255 | 1,628 | 657,324 | 177,259 |
| fs | 592 | 237 | 1,612 | 665,791 | 374,126 |
| net | 275 | 246 | 1,436 | 401,432 | 251,197 |
| lib | 599 | 127 | 254 | 195,083 | 47,077 |
| kernel | 285 | 60 | 433 | 304,278 | 130,204 |
| rust | 710 | 0 | 0 | n/a (new) | n/a |
| security | 92 | 1 | 198 | 45,120 | 14,633 |
| mm | 80 | 26 | 127 | 150,915 | 84,548 |
| io_uring | 87 | 0 | 4 | 26,997 | 10,619 |

(Rows with “n/a (new)” are entirely new trees; line diff is not meaningful
when the vendor path is absent.)

## New syscalls

`cachestat`, `epoll_pwait2`, `fchmodat2`, `fchroot`, `file_getattr`,
`file_setattr`, `futex_requeue`, `futex_wait`, `futex_waitv`, `futex_wake`,
`getxattrat`, `landlock_add_rule`, `landlock_create_ruleset`,
`landlock_restrict_self`, `listmount`, `listns`, `listxattrat`,
`lsm_get_self_attr`, `lsm_list_modules`, `lsm_set_self_attr`,
`map_shadow_stack`, `memfd_secret`, `mount_setattr`, `mseal`,
`open_tree_attr`, `quotactl_fd`, `removexattrat`, `rseq_slice_yield`,
`set_mempolicy_home_node`, `setxattrat`, `statmount`.

## Feature map (first wave)

| id | feature | 7.4 source | 5.10 target | mechanism | tier | status |
|---|---|---|---|---|---|---|
| F-001 | MGLRU | `mm/vmscan.c` (`lru_gen*`, 216 refs), `mm/workingset.c`, `Documentation/admin-guide/mm/multigen_lru.rst` | `mm/vmscan.c`, `mm/workingset.c`, lruvec/page fields | A: kprobe observability; B: policy hooks; C: trampolines; side table for generation state | T1 | **Stage K/L/M parity (`ktramp` 1.5.1, `vmscan_hook` 1.5.0); device-live 2026-12-21** |
| F-002 | VMA rework | `mm/vma.c` (3,715 L), `mm/mmap.c` | `mm/mmap.c`, `mm/memory.c` | source/trampolines; high risk | T1 | inventory |
| F-003 | DAMON | `mm/damon/core.c` (4,311 L) | `CONFIG_DAMON=y`, `DAMON_PADDR=y`, `DAMON_RECLAIM=y`; no `DAMON_SYSFS` | native, not administrable; no backport needed | T1 | **native (observed)** |
| F-004 | alloc_tag | `mm/alloc_tag.c` (1,367 L) | `mm/` | source/module; page_ext | T1 | inventory |
| F-005 | memcontrol-v1 | `mm/memcontrol-v1.c` (2,218 L) | `mm/memcontrol.c` | source port; cgroup ABI | T2 | inventory |
| F-006 | sched_ext | `kernel/sched/ext/ext.c` 12,499 L + `sub.c` 3,229 L | absent | module/hooks; BPF scheduler | T2 | inventory |
| F-007 | io_uring features | `io_uring/zcrx.c` 1,970 L, `net.c` 2,013 L | 4 vendor files | syscall/table + module; high risk | T2 | inventory |
| F-008 | Landlock/LSM | `security/landlock/*`, `security/lsm_init.c` | absent | LSM/hooks + UAPI | T2 | inventory |
| F-009 | TCP-AO/net | `net/ipv4/tcp_ao.c`, MPTCP, Bluetooth ISO | `net/` | source/module hooks | T2 | inventory |
| F-010 | Rust for Linux | `rust/` 710 files | absent | toolchain + abstractions; not drop-in | T2 | inventory |
| F-011 | 31 syscalls | UAPI/table | arm64 syscall table | table patch + CFI-safe trampolines | T2 | inventory |
| F-012 | generic drivers | `drivers/` +14,250 | `drivers/` | source port; vendor-specific out | T3 | inventory |
| F-013 | arm64 features | `arch/` +7,767 | `arch/arm64` | feature-gated source port | T3 | inventory |

## MGLRU: staged, not fake

- **Stage A (next):** kprobe observability on `shrink_node`, `get_scan_count`,
  `page_referenced`/`folio_mark_accessed`; baseline metrics (pgscan, refault,
  latency) in QEMU; no behavior change.
- **Stage B:** policy hook: generation aging/scan balancing in module state,
  keyed by folio/page; adjust scan counts only where safe.
- **Stage C:** trampolines for selected `vmscan` functions with MGLRU logic;
  W^X, CFI-safe entry, rollback.
- **Stage D:** parity subset + documented gaps.

5.10 has no `gen_lru` fields; use a side table or proven spare page flags, not
invented offsets. ABI evidence must be file:line/disasm.

## “Backport everything” statement

Every top-level tree is enumerated in the measured delta (27 rows including
root); the feature map covers the first wave. Execution is staged by tier;
non-runtime trees (Documentation/tools/samples/scripts/usr/LICENSES/certs/
android) are explicitly classified, not silently omitted. No feature is marked
verified until QEMU metrics/behavior + rollback.

## Why this is possible at all

The entry does not require the disabled configs (`KEXEC`, `DEVMEM`,
`MULTIKERNEL`, `LIVEPATCH`, `FUNCTION_TRACER`). It uses loadable modules,
kprobe symbol resolution, and runtime code/hook payloads. That is the
“unique entry point”; the backport layer builds on it.

## F-001 MGLRU — Stage E result (2026-11-11)

`ktramp` 1.1.0 (sha `85d01060…`) implements the runtime decision model at the
`get_scan_count` boundary:

- per-memcg generation tables (vendor `android_vh_shrink_node_memcgs`
  tracepoint for exact attribution);
- shadow-based refault distance: `lruvec->nonresident_age` (offset 96) minus
  `shadow >> 19`;
- young/cold tiering from `mark_page_accessed` page generations;
- SMP-safe text patch with restore; unload clean.

QEMU evidence (`tests/qemu_ktramp_gate.sh`, stock Image, 512 MiB, swapless):

| regime | counters | branch | suppression |
|---|---|---|---|
| cold ext4 cache | `yc=0/398`, `nr_calls=108` | 7 (full scan) | `delta20=2 / pre20=610` |
| forced young `y80` | `fyc=80/20` | 6 | `delta20=376 / pre20=736` = 51.1% |
| forced distance `t5` | `fd=5` | 1 | `delta20=8703 / pre20=8703` = 100% |
| real refault | `MADV_PAGEOUT` 128 KiB | 2 | `tdist=847` |
| restore + unload | — | — | `patched 1→0`, `rmmod_rc=0`, `proc_gone`, `module_gone` |

Stage F (M4 subset, `ktramp` 1.2.0) adds the per-memcg scan-epoch clock from
the vendor tracepoint (`seq`, `window=min(seq,2)`) and scales the refault
threshold by the window (`32*window`); observed `seq` 25→141, `win=2`, cold
branch 7, `y80` 50.64%, `t5` 100%, refault branch 2 (`tdist=847`).

Stage G (M5) adds adaptive ttl (2..4 from thrash), a 4-bucket eviction-age
histogram with branches 8/9, and `vmscan_hook` — a module replacement of
`shrink_lruvec` that runs the kernel's list scanners (`calls=34`,
`scans=8209`, `pgscan=8196`, restore/unload clean). The remaining fidelity gap
(per-generation lists, folio paths, exact `min_ttl_ms`) is documented in
[`MGLRU-PARITY.md`](MGLRU-PARITY.md). These are delivered as side tables plus
`kpatch`/`ktramp`/kprobe hooks on the reclaim path — not as a vmscan rebuild.
The compatibility layer (CFI, MODVERSIONS, vermagic, init/exit relocations,
SMP-safe patching) is the point of `kbootstrap` + `kpatch` + `ktramp`. The gap
list below is about fidelity, not about a missing entry point.


## Recheck 2026-12-21 (device-live)

Re-verified against current code and the live RMX3709 (kernel
`5.10.236-android12-9-o-g74d132f4467a`, all runtime-entry modules loaded):

| id | matrix claim | recheck (observed 2026-12-21) |
|---|---|---|
| F-001 MGLRU | Stage G runtime | **Superseded**: Stage K/L/M parity shipped (`ktramp` 1.5.1, `vmscan_hook` 1.5.0, `mglru_probe` 1.0.6). Native `/sys/kernel/mm/lru_gen` still absent — side-table runtime approach stands. A10 probe on device build: `calls=105`, `oob=0,0`, branch 9. |
| F-003 DAMON | native | **Confirmed**: `CONFIG_DAMON_RECLAIM=y`, `/sys/module/damon_reclaim/parameters` present with `kdamond_pid`. No backport needed. |
| F-002, F-004–F-013 | inventory | **Confirmed**: no landed code in `kernel/`+`modules/` for VMA rework, alloc_tag, memcontrol-v1, sched_ext, io_uring, Landlock, TCP-AO, Rust, new syscalls, drivers, arm64 features. Live: `/sys/kernel/sched_ext` absent. |

Additions since this matrix was written (2026-11-10):

- **`kpaniclog`** — kmsg_dump panic capture to pre-pinned extents. QEMU gate
  passes, but on live UFS its raw-bio writetest returns EIO; the unified
  loader writetests and unconfigures it on failure. Primary panic channel
  remains the userspace forensic collector + OEM `SYSTEM_LAST_KMSG.txt`.
- **Unified single-module packaging** — `tools/build_unified_module.sh`
  embeds every built `.ko` + generated manifest/library into one KernelSU
  module (`bin/modules.manifest.tsv`); the loader arms kpaniclog first and
  loads in manifest order via `ksud insmod`, patch activation opt-in only.
- **BTI landing pads are mandatory on hardware** — a bare `ret` `__cfi_check`
  stub caused a `bad mode` BTI panic on device while QEMU TCG passed.
  All CFI stubs now start with `bti jc`. QEMU-green is not hardware-green.


## Modules landed 2026-12-21 (runtime observability tier)

Complete own-implementation modules, built/QEMU-gated/device-verified and
embedded in the unified growing base (`tools/build_unified_module.sh`,
15 modules in one KernelSU package). These are the runtime-entry tier:
exact 5.10 hook points + side-table accounting. Full semantic backport
(core-mm/sched/syscall implementations) remains the source-port tier and
is not claimed here.

| id | module | mechanism (5.10 symbols) | device evidence (observed) |
|---|---|---|---|
| F-002 | `vma_track` | kprobes: `do_mmap`, `do_munmap`, `__do_munmap`, `exit_mmap` | hooks 1/1/1/1; munmap counted via `__do_munmap` (vendor syscall path) |
| F-004 | `alloc_tag` | kprobes: `__alloc_pages_nodemask`, `__free_pages`; 64-slot caller-LR side table | allocs counting live (1.6M within minutes), unresolved=0 |
| F-005 | `memcg_track` | kprobes: `__mem_cgroup_charge`, `__mem_cgroup_try_charge_swap` | 4 hooks resolved incl. uncharge (1.0.1); device charge hits 66174->79749 |
| F-006 | `sched_track` | kprobes: `finish_task_switch`, `__schedule` | finish_switch 6.2M, schedule 6.4M; sched_ext still absent (baseline) |
| F-007 | `iouring_track` | kprobes: `__arm64_sys_io_uring_enter/setup` | hooked 1/1, 0 hits (no io_uring users on device) |
| F-008 | `lsm_track` | kprobes: `security_file_open`, `security_inode_permission`, `selinux_file_open`, `selinux_inode_permission` | SELinux hooks count (file_open 829, inode_permission 21767); generic copies LTO-cold |
| F-009 | `tcp_track` | kprobes: `tcp_v4_connect`, `inet_csk_accept` | connects 139, accepts 130 |
| F-011 | `syscall_track` | kprobes on resolved 7.4 wrappers | 31-wrapper inventory (1.1.0): 0/31 present on the vendor kernel, honest; io_uring_enter hooked separately |
| F-014 | `tcp_md5` | 8 stop_machine prologue trampolines (`tcp_established_options`, `tcp_syn_options`, `tcp_synack_options`, `tcp_options_write`, `tcp_v4_send_check`, ported `tcp_v4_send_synack`, `tcp_v4_send_reset`, `tcp_v4_send_ack`) + netfilter `NF_INET_LOCAL_IN` | own RFC 2385 MD5SIG backport at `CONFIG_TCP_MD5SIG=n`; QEMU gate PASS (sign/drop rules), device fails=0 tx_signed=19 rx_ok=20; IPv4/MD5 only |

F-010 (Rust for Linux), F-012 (drivers) and F-013 (arm64 features) stay
**inventory**: they are toolchain/source-port boundaries, not runtime
modules, and no stub modules are shipped for them.


## Deep entry points — second wave (2026-12-21, reviewed and re-verified)

Five deep modules give the runtime entry for the F rows that were still at
"inventory". Each is inert by default and becomes active only through its
/proc surface. Full review, findings and incident localization:
[`CODE-REVIEW-20261221.md`](CODE-REVIEW-20261221.md).

| id | module | entry point | mechanism | default state |
|---|---|---|---|---|
| F-002 | `vma_wrap` | kretprobe `do_mmap` (entry args + return) | 64-slot shadow VMA ring, per-slot seqlock, atomic slot claim | detached (`allow_patch=1` + write `1` attaches) |
| F-003 | `damon_ctl` | `/proc/damon_ctl` | drives native `/sys/module/damon_reclaim/parameters/*` via `filp_open`/`kernel_write` | writes only when the operator writes a command |
| F-006 | `sched_policy` | kprobe `finish_task_switch` (`prev` = x0) | 8-slot task-ref ring; self-polling `delayed_work` (20 ms) applies `set_user_nice` in process context; timer via `delayed_work_timer_fn.cfi_jt` | disabled (`policy` write enables) |
| F-008 | `landlock_mod` | kretprobe `security_file_open` + `selinux_file_open` | return-value override to `-EACCES` for one target comm outside a boundary-aware prefix allowlist; `/proc/landlock_mod` always exempt | `enforce=0`, no target |
| F-011 | `cachestat_mod` | `/proc/cachestat_mod` | `pagecache_get_page` + `PageUptodate`/`PageDirty`/`PageWriteback` range accounting (7.4 slot 451 is out of the 449-entry table — honest boundary) | query-only |

Verification (2026-12-21, observed):
- QEMU vendor Image: 20/20 probe gates PASS; 19/19 SMP stress gates PASS
  (4 vCPU MTTCG, forked mmap/munmap/open/sched stressor + busy sh loops).
- Device (RMX3709, boot `72a72194`, 18/18 one-module tests PASS, no hang):
  `vma_wrap` wraps=1793; `sched_policy` applies=15; `landlock_mod` allowed=55
  denied=21 (scoped sh denied, control file exempt); `damon_ctl` min_age
  applied+restored; `cachestat_mod` present=8 uptodate=8.
- Defects found and fixed during the review (all root-caused, see review doc):
  ABI arg register (`finish_task_switch(prev)` is x0), workqueue defer instead
  of `set_user_nice` in the handler, no `schedule_work` under the rq lock
  (self-polling delayed work), CFI canonical-jump-table stub for
  `delayed_work_timer_fn`, kretprobe (not kprobe post_handler) for return
  override, 17 proc-write handlers return the original count, `pagecache_get_page`
  instead of inline `find_get_page`, SMP guard (`allow_smp=0`) on text-patch
  probes, spinlock-coherent policy snapshots, mutex-serialized proc reads.

Tests added: `tests/qemu_smp_stress_gate.sh`, `tests/stress_guest.c`,
`tests/device_deep_test.sh`, `tests/run_qemu_gates.sh`,
`tools/audit_hook_safety.mjs` (static hook-safety linter, 0 violations).
