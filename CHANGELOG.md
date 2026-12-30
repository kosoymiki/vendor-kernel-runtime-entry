# Changelog

All notable changes to **H2 Runtime Entry** (vendor-kernel-runtime-entry) are
recorded here. The current release is always the only one on the GitHub
**Releases** tab; older release objects are pruned automatically when a new
release is published (git tags are kept). Detailed per-release notes are
generated from `versions.json` by `tools/release_notes.py`.

## v2.1.7 — 2026-12-30 — `tcp_md5` IPv4+IPv6 + TCP-AO (RFC 5925/5926)

**Package:** `module.zip` with **22 modules**. One module upgraded, no breaking
changes.

### Upgraded modules

- `tcp_md5` 1.1.0 — own TCP MD5SIG (RFC 2385) + TCP-AO (RFC 5925/5926) for
  IPv4 and IPv6, independent of `CONFIG_TCP_MD5SIG=n` / `CONFIG_TCP_AO=n`.
  Self-contained MD5, SHA-1, SHA-256, HMAC-SHA1/SHA-256, AES-128-CMAC (RFC 4493),
  RFC 5926 KDF, AO connection ISN/SNE state; 11 stop_machine prologue
  trampolines (8 IPv4 + 3 IPv6) and v4/v6 `NF_INET_LOCAL_IN` verify hooks;
  `/proc/tcp_md5` gains `v6`, `ao add/del`, algo/keyid/maclen and new counters.
  Gate: `tests/qemu_tcp_md5_gate.sh` (17/17 cases PASS, all 4 algorithms both
  positive and negative), `tests/device_deep_test.sh tcp_md5` (SMP, 0 fails).

### Evidence (this release)

- Host crypto vectors: 8/8 SHA/HMAC/AES/CMAC RFC vectors + 6/6 RFC 5926 KDF
  vectors (v4/v6 x 3 algorithms) against Python `cryptography`.
- QEMU: `qemu_tcp_md5_gate` PASS 17/17 (`tx_signed=65 rx_ok=60 ao_ok=82
  ao_bad=2 ao_missing=1 v6_signed=22`).
- Device: `device_deep_test.sh tcp_md5` PASS `fails=0` (`hooks_patched=11`,
  `v6_signed=10`, `ao_ok=20`, bad-key drops on both MD5 and AO).
- Static: `tools/check_versions.py` PASS, `tests/static_checks.sh` PASS.

## v2.1.6 — 2026-12-29 — new ntsync module (22 modules)

**Package:** `module.zip` with **22 modules**. One new module, no breaking
changes.

### New modules

- `ntsync` 1.0.0 — runtime port of the 7.4 ntsync driver: own
  `/dev/ntsync` miscdevice, anon-inode sem/mutex/event objects,
  `WAIT_ANY`/`WAIT_ALL` with deadlines and atomic take/rollback, all 14
  UAPI ioctls. Gate: `tests/qemu_ntsync_gate.sh`.

### Evidence (this release)

- QEMU: `qemu_ntsync_gate` PASS (sem acquire/release, event set/wait/
  timeout -ETIMEDOUT).
- Static: `tools/check_versions.py` PASS, `tests/static_checks.sh` PASS.

## v2.1.5 — 2026-12-25 — futex2 syscall handlers

**Package:** `module.zip` with **21 modules** (unchanged set). No new modules,
no breaking changes.

### Deepened modules

- `syscall_track` dispatch gains the futex2 family: `futex_waitv` (449),
  `futex_wake` (454), `futex_wait` (455), `futex_requeue` (456) — 7.4 flag
  validation (`futex2_to_flags`, SIZE_32-only) delegated to the vendor
  `futex_wait`/`futex_wake`/`futex_requeue` cores; `futex_waitv` waits
  sequentially under a shared absolute deadline.
  Gate: `tests/qemu_futex_wave_gate.sh`.

### Evidence (this release)

- QEMU: `qemu_futex_wave_gate` PASS (EAGAIN on mismatch, wake/requeue 0,
  dispatch=4); wave-1 gate unchanged PASS.
- Static: `tools/check_versions.py` PASS, `tests/static_checks.sh` PASS.

## v2.1.4 — 2026-12-25 — syscall dispatch wave-1 (cachestat/mseal/epoll_pwait2)

**Package:** `module.zip` with **21 modules** (unchanged set), one deepened
from its 7.4 sources. No new modules, no breaking changes.

### Deepened modules

- `syscall_track` 1.1.0 — module-owned dispatch for 7.4 numbers the vendor
  table cannot reach (`__NR_syscalls`=449): copied-prologue trampoline on
  `el0_svc_common` serving `cachestat` (451, own filemap accounting),
  `mseal` (462, 7.4 validation + seal registry) and `epoll_pwait2` (441,
  timespec64 conversion + own sigmask handling + `do_epoll_wait`
  delegation). Unknown numbers fall through to vendor dispatch honestly.
  Gate: `tests/qemu_syscall_wave_gate.sh`.

### Evidence (this release)

- QEMU: `qemu_syscall_wave_gate` PASS (dispatch=3, cachestat/mseal/
  epoll_pwait2 counters=1, fallback460=-ENOSYS).
- Static: `tools/check_versions.py` PASS, `tests/static_checks.sh` PASS,
  `tools/audit_hook_safety.mjs` files=22 violations=0 warnings=0.

## v2.1.3 — 2026-12-25 — Landlock domains/rulesets runtime port

**Package:** `module.zip` with **21 modules** (unchanged set), one deepened
from its 7.4 sources. No new modules, no breaking changes.

### Deepened modules

- `landlock_mod` 1.1.0 — own rulesets (handled-access mask + prefix rules
  granting 7.4 `LANDLOCK_ACCESS_FS_*` rights), `restrict` binding rulesets
  as domain layers to the calling task (restrict_me semantics), and
  layer-intersection enforcement at the `security_file_open`/
  `selinux_file_open` kretprobes. The legacy comm allowlist remains as
  the level-0 form. Gate: `tests/qemu_landlock_gate.sh`.

### Evidence (this release)

- QEMU: `qemu_landlock_gate` PASS (create/add/restrict, allowed/denied/
  control opens, counters created=1 restricted=1 denied=1).
- Static: `tools/check_versions.py` PASS, `tests/static_checks.sh` PASS,
  `tools/audit_hook_safety.mjs` files=22 violations=0 warnings=0.

## v2.1.2 — 2026-12-24 — queue-2 backports: VMA lifecycle, codetag semantics, sched_ext ops

**Package:** `module.zip` with **21 modules** (unchanged set), three deepened
from their 7.4 sources. No new modules, no breaking changes.

### Deepened modules

- `vma_wrap` 1.1.0 — per-mm VMA lifecycle registry: merge/split/trim/modify
  accounting mirroring 7.4 `mm/vma.c` (`can_vma_merge_left/right`,
  `is_mergeable_vma`) on `do_mmap`/`__do_munmap`/`do_mprotect_pkey`/
  `mremap`/`do_brk_flags`/`exit_mmap`; mremap arguments via
  `syscall_get_arguments` semantics, move only on success.
  Gate: `tests/qemu_vma_lifecycle_gate.sh`.
- `alloc_tag` 1.1.0 — codetag accounting semantics runtime port: per-callsite
  LR tags, per-cpu {bytes,calls}, add-on-success via
  `__alloc_pages_nodemask` kretprobe, sub-on-free by stored page->tag
  reference at `__free_pages`/`__free_pages_ok`/`free_unref_page`/
  `free_unref_page_commit`. Gate: `tests/qemu_alloc_tag_gate.sh`.
- `sched_policy` 1.1.0 — sched_ext ops-decision layer: `select_cpu` on
  `select_task_rq`, `enqueue` on `wake_up_new_task`, `dispatch` on
  `finish_task_switch`; comm-prefix rules {nice, cpu_hint}, nice applied
  by delayed work only. Probe + SMP stress gates PASS.

### Evidence (this release)

- QEMU: `qemu_vma_lifecycle_gate` PASS (mergeL=1, splits=37, mremaps=1);
  `qemu_alloc_tag_gate` PASS (live_bytes 999424 -> 9392128 -> 1871872);
  sched_policy probe + SMP stress PASS.
- Static: `tools/check_versions.py` PASS, `tests/static_checks.sh` PASS,
  `tools/audit_hook_safety.mjs` files=22 violations=0 warnings=0.

## v2.1.1 — 2026-12-22 — 21-module base, own TCP-MD5SIG backport, M5 semantic clock

**Package:** `module.zip` with **21 modules** in one KernelSU module + manifest +
library index. All 21 built from source with the vendor CFI/ABI adaptation.

### New module

| F row | module | entry point | what it does |
|---|---|---|---|
| F-014 | `tcp_md5` | 8 stop_machine prologue trampolines | own RFC 2385 TCP MD5SIG backport (7.4 port) because the vendor kernel has `CONFIG_TCP_MD5SIG=n`: options builders, `tcp_options_write`, `tcp_v4_send_check`, ported `tcp_v4_send_synack`, reset/ack; `/proc/tcp_md5` (0600) key table; netfilter `NF_INET_LOCAL_IN` verify with the 7.4 drop rules. Boundaries: IPv4 only, MD5 only (no TCP-AO). |

### Deepened modules

- `ktramp` 1.6.0 — Stage N (M5 semantic port, mode 4): the 7.4 `lru_gen` generation
  clock (`should_run_aging`/`inc_max_seq`/`inc_min_seq` coupling window), eviction-token
  refault recency (`lru_gen_test_recent`) and `timestamps`-based `min_ttl` under real
  reclaim. Fixes on the way: 5.10 shadow eviction timestamp shift 19 -> 18, measured
  distance 0 is a real refault (`has_d`). Gate: `tests/qemu_ktramp_stageN_gate.sh`.
- `cachestat_mod` 1.1.0 — full 7.4 `filemap_cachestat` port (+ `cs_xas_get_order`,
  `workingset_test_recent`, pin/unpin, hugetlbfs `-EOPNOTSUPP`); shmem recent boundary
  explicit on 5.10. Gate: `tests/qemu_cachestat_gate.sh`.
- `mglru_probe` 1.1.0 — modes 0-5 policy (nr[] scaling, generation-aware, priority)
  gated by `tests/qemu_mglru_modes_gate.sh`.
- `damon_ctl` 1.1.0 — all 21 native `damon_reclaim` parameters (15 rw + 6 ro readback).
- `memcg_track` 1.0.1 — all 4 charge/uncharge hooks resolved (was 2 honest-unresolved).
- `syscall_track` 1.1.0 — inventory of all 31 new 7.4 wrappers (0/31 present on vendor).

### Evidence (this release)

- QEMU: 21/21 probe gates PASS, 20/20 SMP stress PASS, 0 FAIL on the stock Image.
- Device: 18 one-module modes PASS (boot `72a72194`), incl. `tcp_md5` (fails=0,
  tx_signed=19 rx_ok=20), `old_mglru`, `damon_ctl`, `cachestat_mod`.
- Static: `tools/check_versions.py` PASS, `tests/static_checks.sh` PASS,
  `tools/audit_hook_safety.mjs` files=22 violations=0 warnings=0.
- Full per-module verdict and honest tier boundaries:
  [`docs/COMPLETENESS-AUDIT-20261222.md`](docs/COMPLETENESS-AUDIT-20261222.md).

## v2.1.0 — 2026-12-21 — unified 20-module base, deep 7.4 entry points, SMP-first gates

**Package:** `module.zip` with **20 modules** in one KernelSU module + manifest +
library index. All 20 built from source with the vendor CFI/ABI adaptation.

### New modules (deep 7.4 entry points — inert by default, `/proc` activated)

| F row | module | entry point | what it does |
|---|---|---|---|
| F-002 | `vma_wrap` | kretprobe `do_mmap` | shadow VMA ring (64 slots, per-slot seqlock), entry args + return; `allow_patch=1` + write `1` attaches |
| F-003 | `damon_ctl` | `/proc/damon_ctl` | drives native `damon_reclaim` sysfs (`min_age`, `aggr_interval`, `enabled`) via `filp_open`/`kernel_write` |
| F-006 | `sched_policy` | kprobe `finish_task_switch` (`prev`=x0) | 8-slot task-ref ring + self-polling delayed work → `set_user_nice`; timer via the CFI jump-table stub `delayed_work_timer_fn.cfi_jt` |
| F-008 | `landlock_mod` | kretprobe `security_file_open` + `selinux_file_open` | return override to `-EACCES` for one target comm outside a boundary-aware allowlist; `/proc/landlock_mod` always exempt |
| F-011 | `cachestat_mod` | `/proc/cachestat_mod` | `pagecache_get_page` + `PageUptodate/PageDirty/PageWriteback` range accounting (slot 451 is out of the 449-entry table — honest boundary) |

### New modules (observability trackers and panic capture)

- `vma_track` — VMA lifecycle counters (`do_mmap`, `do_munmap`, `__do_munmap`, `exit_mmap`)
- `alloc_tag` — `__alloc_pages_nodemask`/`__free_pages` caller-LR slots + per-order histogram
- `memcg_track` — `__mem_cgroup_charge`, `__mem_cgroup_try_charge_swap` counters (`mem_cgroup_uncharge` absent, honest)
- `sched_track` — `finish_task_switch` / `__schedule` counters (sched_ext baseline)
- `lsm_track` — `security_*` + `selinux_*` file-open / inode-permission counters
- `tcp_track` — `tcp_v4_connect`, `inet_csk_accept`, `tcp_v4_do_rcv` counters (`tcp_md5_hash` absent, honest)
- `iouring_track` — `__arm64_sys_io_uring_enter/setup` counters (args read from the user pt_regs)
- `syscall_track` — 7.4 syscall wrapper presence + hits (present/absent honest)
- `kpaniclog` — `kmsg_dump` panic/oops capture to pre-pinned block extents, raw-bio writetest guard, armed first by the loader

### Code review fixes (root causes)

- **D1** `sched_policy`: `prev` read from `regs[1]` instead of `regs[0]` (vendor `finish_task_switch(prev)` puts `prev` in `x0`); fixed, same in `sched_track`.
- **D2/D18** `sched_policy`: `set_user_nice()` in an rq-locked handler → task-ref ring + workqueue; then `schedule_work()` under the rq lock (deadlock `wake_up_worker → try_to_wake_up → task_rq_lock`) → self-polling `delayed_work`, handler only pushes to the ring.
- **D20** CFI canonical jump tables: kernel callback pointers supplied by a module (timer `delayed_work_timer_fn`) must use `<fn>.cfi_jt` — raw function address panics with `CFI failure`; fixed via `kln("delayed_work_timer_fn.cfi_jt")`.
- **D5/D6/D19** `landlock_mod`: kretprobe (not kprobe `post_handler`) for return-value override; spinlock-coherent policy; boundary-aware prefix match; `current->fs` guard; control-file exemption; `enforce 1` parsing.
- **D7/D16** `cachestat_mod`: `Page*` accessors instead of raw flags word; `pagecache_get_page` (the inline `find_get_page` is absent from kallsyms); `nr<=65536`; overflow-safe parsing.
- **D8** `vma_wrap`: atomic slot claim + per-slot seqlock; mutex on attach/detach.
- **D9** `ktramp`: unregister only probes that were actually registered (`ek_reg/rk_reg`).
- **D10** `ktramp`/`vmscan_hook`/`kpatch`: SMP text-patch guard `allow_smp=0` (refuse when `num_online_cpus() > 1`).
- **D17** all 17 proc-write handlers returned the trimmed length instead of the original count → busybox `full_write` retry corrupted parsing (`sh: write error: Invalid argument`); now return `(ssize_t)len` and reject overlong lines.
- **D11–D15** atomic counters in `mglru_probe`/`vmscan_hook`; mutex-serialised proc reads in 8 trackers; local read buffer in `kpaniclog`; watcher false-positive patterns fixed (`oops:` matched `ramoops:`, `tombstone` matched `tombstoned`); compiler warnings at zero; `ll_read` stack frame < 2048.
- **Tooling:** unified builder with fingerprint cache + mold fallback; loader health-poll instead of fixed sleep; manifest-driven `status`.

### New gates and debug harness

- `tests/qemu_smp_stress_gate.sh` + `tests/stress_guest.c` — 4 vCPU MTTCG gate: forked mmap/munmap/open/read/sched_yield stressor + busy-sh loops, crash-signature scan; **19/19 modules PASS**; caught five real defects before any device run.
- `tests/device_deep_test.sh` — one module per call, synced breadcrumb on disk (last completed step survives a freeze).
- `tests/run_qemu_gates.sh` — probe + SMP stress gates for every module.
- `tools/audit_hook_safety.mjs` — static hook-safety lint (atomic-context APIs, post_handler return override, raw page flags, SMP patch guard, d_path fs guard, shared read buffers, ABI register): `files=21 violations=0`.
- Release automation: `tools/release_notes.py` (this page's source), `tools/release_prune.sh` + `.github/workflows/release.yml` (auto-prune old releases on publish).

### Verified

- QEMU: 20/20 probe gates PASS; 19/19 SMP stress gates PASS; ktramp Stage E (cold `calls=91`, `y80` branch 6, `t5` branch 1 100%, `a80` branch 8, `a10` branch 9, `ref` branch 2, restore/unload clean); `vmscan_hook` gate (`calls=89 scans=18903 moved=9374640 ttl_ms=20000 pgscan=8424`); `shrink_node_memcgs` gate (`sn_calls=3 sn_boost=1 pgscan=2208`); stack gate (`ktramp calls=88 policy_applied=88`, `vmscan calls=88 scans=20666 moved=9206296`).
- Device (boot `72a72194`, RMX3709, no hang): 18/18 one-module tests PASS — `vma_wrap wraps=1793`; `sched_policy applies=15`; `landlock_mod allowed=55 denied=21`; `damon_ctl min_age 60000000` applied+restored; `cachestat_mod present=8 uptodate=8`; `alloc_tag allocs 18227→97581`; `tcp_track rcvs 2→27`; 6 trackers hooks=1; `ktramp/vmscan_hook/kpatch` SMP patch refused; `mglru_probe`/`kpaniclog` OK.
- Install: `/data/adb/modules/h2-runtime-entry` = 20-module unified build; `runtime-loader.sh load` → `all healthy`; deep entries inert by default (`attached=0`, `enforce=0`, `enabled=0`).
- Docs: README EN/RU fully refreshed (20-module tables, evidence, roadmap, versions, docs), all 20 module READMEs rewritten, `docs/CODE-REVIEW-20261221.md` (+ RU), `docs/ENTRYPOINTS.md/.ru.md`, `docs/RELEASE.md`, `docs/VMSSCAN-HOOK.md/.ru.md`, `docs/BACKPORT-7.4.md/.ru.md`; **11 generated infographics** (new `deep-modules.svg`, 20-card `library.svg` grid, refreshed matrix/roadmap/evidence).

## Earlier releases (history; release objects pruned automatically)

- **v2.0.1** — safety: `allow_patch` opt-in (default 0), stop_machine-only text patching, in-flight drain before unload, gdb entry-verification gate.
- **v2.0.0** — MGLRU Stage K/L/M functional parity: generation clock (`min_seq`/window), hot-page bloom filter, tiered generation scan, `min_ttl` floor.
- **v1.9.0** — MGLRU Stage K: per-memcg resident generation histogram, `min_seq`/window clock.
- **v1.8.0** — Stage J: `shrink_node_memcgs` entry hook (copied-prologue trampoline, priority boost).
- **v1.7.0** — Stage I: generation sort over all four evictable lists, folio head normalization, THP runtime-disabled evidence.
- **v1.6.0** — Stage H: generation-bucket sort of inactive lists (oldest-first).
- **v1.5.0** — `vmscan_hook` 1.1.0 young-page rotation (`moved`, `ttl_ms`), rebuild-identical `.ko`.
- **v1.4.0** — stack gate: `ktramp` policy + `vmscan_hook` custom `shrink_lruvec` compose under real reclaim.
- **v1.3.0** — MGLRU Stage G (M5): adaptive ttl, eviction-age branches 8/9, `vmscan_hook`.
- **v1.2.0** — MGLRU Stage F (M4 subset): per-memcg scan-epoch clock `seq`/`win`, window-scaled refault threshold.
- **v1.1.0** — MGLRU Stage E: generation-tier young/cold policy, shadow refault distance, `delta/pre` gate.
- **v1.0.4** — `mglru_probe` mode 5 priority policy, A/B reclaim gate.
- **v1.0.3** — `ktramp` full-function trampoline, real-reclaim gate, SVG infographics, README overhaul.
- **v1.0.2** — `kpatch` text-patch probe, `mglru_probe` Stage A/B, entry matrix.
- **v1.0.1** — bilingual docs, full adaptation and CVE-patching chains.
- **v1.0.0** — vendor-ABI LKM, CFI bridge, payload bus, KernelSU package.
