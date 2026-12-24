# Completeness audit — all 21 modules vs the 7.4 / vendor originals (2026-12-22)

This document answers one question with evidence: **is every module in this
repository a complete, 100 % implementation of its engineering intent, and where
is the original 7.4 / vendor code actually ported?**

Scope: the 21 modules of the unified `module.zip` (the 20 modules of release
2.1.0 plus the new `tcp_md5` module), compared against

- **7.4 original** — `linux-7.4-final-sparse` (`mm/vmscan.c` 8289 lines,
  `mm/filemap.c` 4848, `mm/vma.c` 3743, `mm/alloc_tag.c` 1367,
  `security/landlock/fs.c` 2142, `mm/damon/reclaim.c` 473,
  `kernel/sched/core.c` 11433, `net/ipv4/tcp_*.c`, `lib/crypto/md5.c`,
  `include/uapi/asm-generic/unistd.h` 340 syscalls vs vendor 309 = 31 new);
- **vendor original** — `realme-gt3-kernel` (5.10.236-head, Android 12 base) and
  the stock Image kallsyms (symbol addresses, callers, inlining, `.cfi_jt`).

Method: per module — read the original, read the module source, compare
function by function, disassemble the entry point in the stock Image where the
hook relies on kernel ABI, run the QEMU gate (stock Image) and the device test,
then fix every gap found and re-run.

**Definition of 100 % used here:** every surface the module documents or claims
exists, works end to end, and is proven by a gate — no dead code, no unwired
branch, no dead counter, no silent unresolved hook. Where an upstream 7.4
feature cannot exist as a module (config `=n`, compile-time instrumentation,
a whole kernel subsystem), the boundary is either **backported as its own
module** (the `tcp_md5` rule below) or stated explicitly with evidence and
counted — never faked.

---

## Rule applied on the way: `=n` → find the entry point, write the backport

When a 7.4 feature is compiled out with `CONFIG_*=n`, we do not stop at a
"honest absence" note. We find the kernel entry points in the vendor Image
(disassembly + kallsyms: who calls whom, what is inlined, where CFI jump-table
stubs branch to) and write our own backport module that works with `=n`.
`tcp_md5` (below) is the worked example: `CONFIG_TCP_MD5SIG=n` removed the
whole MD5 option/hash/verify path from the vendor kernel, and the repository
now ships a full RFC 2385 implementation that runs on that kernel.

---

## Master table

| # | module | original (7.4 / vendor) | what the module is | audit finding | fixed in 2.1.1 | verdict |
|---|---|---|---|---|---|---|
| 1 | `kbootstrap` | none (own base) | CFI bridge, kallsyms, raw payload bus, `/proc/kbootstrap` | no gap | — | 100 % own-intent |
| 2 | `kpatch` | none (own probe) | save/patch/verify/restore a syscall body, SMP guard | proc write returned len on error | error-path fix, 1.0.4 | 100 % |
| 3 | `scprobe` | none (own probe) | `scan_control` offset evidence (0x2b priority) | no gap | — | 100 % |
| 4 | `mglru_probe` | 7.4 `mm/vmscan.c` MGLRU policy (probe tier) | Stage A kprobes + Stage B policy via `/proc/mglru_probe` | modes 1–3 not implemented in the handler, `cur_gen` constant (mode 4 degenerate), dead counters, stale header | **full rewrite 1.1.0** | 100 % of documented API |
| 5 | `vmscan_hook` | 7.4 `shrink_lruvec` / `shrink_node_memcgs` policy tier | text-patch trampoline, four-list generation sort, memcg entry hook | no gap (gates PASS) | — | 100 % of tier intent; T2 boundary (not full `lru_gen`) |
| 6 | `ktramp` | 7.4 MGLRU Stage E/F/G/K/L/M parity (probe tier) | full-function `get_scan_count` trampoline, bloom, tiers, min_ttl | no gap (Stage gates PASS) | — | 100 % of tier intent; T2 boundary (not full `lru_gen`) |
| 7 | `kpaniclog` | 7.4 pstore/kmsg_dump | panic/oops capture to pre-pinned block extents | no module gap; hardware boundary: no pstore dmesg zone (`ramoops record_size=0`), raw-bio EIO on UFS → fail-closed | — | 100 % own-intent; documented hw boundary |
| 8 | `vma_track` | 7.4 `mm/vma.c` lifecycle | `do_mmap/do_munmap/__do_munmap/exit_mmap` counters | proc write returned len on error | error-path fix, 1.0.1 | 100 % tracker intent; `vma.c` split/merge not mirrored |
| 9 | `alloc_tag` | 7.4 `mm/alloc_tag.c` (compile-time codetag profiling) | runtime side table: caller-LR slots + order histogram | proc write returned len on error | error-path fix, 1.0.1 | 100 % probe intent; compile-time profiling is a stated boundary |
| 10 | `memcg_track` | vendor memcg charge path | charge-path counters | `mem_cgroup_uncharge` is not a symbol on this kernel → hook unresolved | **4 resolved hooks** (`__mem_cgroup_charge`, `__mem_cgroup_try_charge_swap`, `__mem_cgroup_uncharge`, `obj_cgroup_uncharge`), unresolved=0, 1.0.1 | 100 % |
| 11 | `sched_track` | 7.4 `sched_ext` baseline | `finish_task_switch`/`__schedule` counters, `prev`=x0 | proc write returned len on error | error-path fix, 1.0.1 | 100 % baseline intent |
| 12 | `lsm_track` | 7.4 LSM hooks | 4 hooks: `security_*`/`selinux_*` file open + inode permission | proc write returned len on error | error-path fix, 1.0.1; device hooks 4/4 | 100 % |
| 13 | `tcp_track` | 7.4 TCP path | `tcp_v4_connect`/`inet_csk_accept`/`tcp_v4_do_rcv` counters | `tcp_md5_hash` absent because `CONFIG_TCP_MD5SIG=n` | boundary replaced by new `tcp_md5` module; error-path fix 1.0.1 | 100 % + MD5 moved to `tcp_md5` |
| 14 | `iouring_track` | 7.4 io_uring entry | `__arm64_sys_io_uring_enter/setup` counters, args from user pt_regs | proc write returned len on error | error-path fix, 1.0.1 | 100 % |
| 15 | `syscall_track` | 7.4 syscall table (+31 wrappers) | presence/hit inventory of 7.4 syscalls | header claimed 31 syscalls, table had 8 | **full 31-wrapper delta**, 1.1.0 (0/31 present on vendor 5.10, honest) | 100 % inventory intent |
| 16 | `vma_wrap` | 7.4 `do_mmap` entry (F-002) | kretprobe `do_mmap` shadow ring, seqlock, atomic claim | proc write returned len on error | error-path fix, 1.0.1 | 100 % |
| 17 | `damon_ctl` | 7.4/vendor `damon_reclaim` control | `/proc/damon_ctl` over sysfs | only 3 of 21 vendor parameters exposed | **all 21 params** (15 rw set+get, 6 ro get), `kernel_read`, readback, legacy shortcuts, 1.1.0 | 100 % |
| 18 | `landlock_mod` | 7.4 Landlock LSM entry | kretprobe return override, comm allowlist | proc write returned len on error | error-path fix, 1.0.1 | 100 % entry intent; Landlock domains/rulesets not ported |
| 19 | `sched_policy` | 7.4 sched entry (F-006) | `finish_task_switch` ring + delayed-work `set_user_nice` (cfi_jt stub) | proc write returned len on error | error-path fix, 1.0.1 | 100 % entry intent |
| 20 | `cachestat_mod` | 7.4 `mm/filemap.c:4650 filemap_cachestat()` + `lib/xarray.c:xas_get_order()` + `mm/workingset.c:workingset_test_recent()` | `/proc/cachestat_mod` | old version used `pagecache_get_page` loop; **not the 7.4 algorithm** (no evicted / recently-evicted, no xarray order walk, no marks) | **full 7.4 port**, 1.1.0 | 100 % for regular files; shmem-recent boundary |
| 21 | `tcp_md5` | 7.4 `net/ipv4/tcp_{output,ipv4,input}.c` + `lib/crypto/md5.c` + `tcp.c` MD5 paths (config `=n` on vendor) | **new**: own RFC 2385 TCP MD5SIG | — (new module) | 1.0.0 full module | 100 % IPv4 MD5; TCP-AO/IPv6 are out of this module's scope |

---

## What was actually fixed in 2.1.1

### mglru_probe 1.1.0 — the dead documented API is now real

Original defect (audit): the module's own documentation advertised modes
`1` anon-light / `2` file-light / `3` aggressive `nr[]` heuristics, but the
shrinking entry handled only `m == 4 || m == 5`; `cur_gen` was never
incremented (mode 4 was a constant), and the counters printed as `changed=0`
forever because nothing could change.

Rewrite (`modules/mglru/mglru_probe_core.c`, 393 lines):

- `get_scan_count` is hooked by one kretprobe: the entry handler counts the hit
  and saves `nr = regs[2]`; the return handler rewrites `nr[0..3]`:
  `1` anon-light (`nr[0], nr[1] /= 2`), `2` file-light (`nr[2], nr[3] /= 2`),
  `3` aggressive (`v += v/2`, cap 256).
- `mode 4` generation-aware priority: the 1024-entry `mark_page_accessed`
  side table is sampled for tracked / young / ratio (`cur_gen` advances every
  256 accesses) and `scan_control.priority` (offset `0x2b`, verified by
  `scprobe`) is **clamped downward** to the age tier: ratio ≥ 60 → 2,
  ≤ 30 → 0, else 1. Downward only on purpose: the vendor
  `do_try_to_free_pages()` runs `while (--sc->priority >= 0)` and
  `balance_pgdat()` runs `while (sc.priority >= 1)` — raising the priority in a
  hook would pin the reclaim loop forever when nothing is reclaimable.
- `mode 5` sets priority to 0; every decision is counted (`phits`, `changed`,
  `gt0`, `zero`, `t0/t1/t2`), the last `before/after` snapshot is recorded
  under `mg_lock`, and the compact `sum` line carries everything a gate needs.
- invalid modes (`6`, garbage) are rejected with `-EINVAL`; `0` restores the
  read-only probe.

Gate: `tests/qemu_mglru_modes_gate.sh` — one boot, swap enabled, fresh
`fillmem` pressure per mode (`drop_caches` before mode 1 so the anon targets
are non-zero):

| mode | measured |
|---|---|
| 0 | hooks counted, `bef == aft`, `changed = 0`, `phits = 0` |
| 1 | `bef 61,0,0,0 → aft 30,0,0,0` (anon halved), `changed = 6` |
| 2 | `bef 0,0,220,2 → aft 0,0,110,1` (file halved), `changed = 124` |
| 3 | `bef 0,0,69,64 → aft 0,0,103,96` (`v+v/2`), `changed = 193` |
| 4 | `trk=422 yng=11 ratio=2 z=2 t0=2 changed=195 phits=249`, `bef == aft` |
| 5 | `z=4 changed=197 phits=251`, `bef == aft` |

Device (`old_mglru`): 6/6 hooks `reg=1 err=0`, modes 1–5 accepted, `6`/`x`
rejected, `acc 29094 → 40437`, `cur_gen` advanced to 172.

### damon_ctl 1.1.0 — all 21 vendor parameters

The vendor `CONFIG_DAMON_RECLAIM=y` module exposes 21 parameters
(`mm/damon/reclaim.c`): 15 writable (`min_age`, `quota_ms`, `quota_sz`,
`quota_reset_interval_ms`, `wmarks_interval`, `wmarks_high`, `wmarks_mid`,
`wmarks_low`, `sample_interval`, `aggr_interval`, `min_nr_regions`,
`max_nr_regions`, `monitor_region_start`, `monitor_region_end`, `enabled`) and
6 read-only statistics (`kdamond_pid`, `nr_reclaim_tried_regions`,
`bytes_reclaim_tried_regions`, `nr_reclaimed_regions`,
`bytes_reclaimed_regions`, `nr_quota_exceeds`). The module now covers all of
them: `set <param> <value>`, `get <param>`, legacy `min_age/aggr/enabled`, `0`
reset, readback of every write through `kernel_read`, read-only and unknown
names rejected. Device: `fails=0`, `writes_ok=6 reads_ok=2 writes_fail=0`,
`params=21 rw=15 ro=6`.

### cachestat_mod 1.1.0 — the actual 7.4 algorithm

Ported from the 7.4 sources: `filemap_cachestat()` (RCU `xas_find` walk over
`mapping->i_pages`, `xas_retry`, boundary clamping, `xa_is_value` shadows,
`xas_get_mark(PAGECACHE_TAG_DIRTY/WRITEBACK)`), `xas_get_order()` verbatim as
`cs_xas_get_order()`, `workingset_test_recent(shadow, file=true)` on the 5.10
shadow layout (zero `bucket_order` on 64-bit, `MEM_CGROUP_ID_SHIFT` /
`NODES_SHIFT` from the kernel headers, `pn->lruvec.nonresident_age` +
`lruvec_stat`), hugetlbfs `-EOPNOTSUPP`, DAX zeros; and `/proc/cachestat_mod`
now reports the 7.4 `struct cachestat` fields `nr_cache nr_dirty
nr_writeback nr_evicted nr_recently_evicted`, plus `pin <path>` / `unpin` so
the inode/mapping stays alive across pressure like an open fd.

Gate `tests/qemu_cachestat_gate.sh`: before read `nr_cache=0`; after read
`nr_cache=4096 nr_dirty=0 nr_writeback=0 nr_evicted=0`; dirty page `nr_dirty=1`;
subrange `[10,15)` `nr_cache=5`; bad queries rejected; after pin+`fillmem`
pressure `nr_cache=0 nr_evicted=4096 nr_recently_evicted=0`.

Boundary: shmem xarray value entries are swap entries on 5.10 and the 5.10 swap
cache keeps no workingset shadow (`swap_cache_get_shadow` does not exist), so
shmem entries are counted in `nr_evicted` only; `nr_recently_evicted` requires
the 7.4 criterion (refault distance ≤ workingset size), which can legitimately
be 0 when no active-file/anon workingset remains.

### memcg_track 1.0.1, syscall_track 1.1.0, 15 proc-write handlers

- `memcg_track`: `mem_cgroup_uncharge` does not exist in the vendor kallsyms;
  the real entry points are `__mem_cgroup_uncharge` and `obj_cgroup_uncharge`.
  Hooks are now 4, all `reg=1`, `unresolved=0` (device).
- `syscall_track`: header said 31, table had 8; now the full 31-wrapper delta
  list (`__arm64_sys_*` for every `__NR_*` new in 7.4). Observed on the vendor
  kernel: 0/31 present (`unresolved=31`) — the honest inventory.
- every proc write handler (15 modules) returned the trimmed length on a copy
  error instead of the negative errno; fixed (`if (n < 0) return n;`).

### tcp_md5 1.0.0 — the `=n` rule proven: own TCP MD5SIG

`CONFIG_TCP_MD5SIG` is not set in the vendor kernel, so the stock kernel has no
MD5 option path at all. Entry points found in the stock Image:

- `tcp_established_options` (28 BL callers), `tcp_syn_options` (1),
  `tcp_synack_options` (1), `tcp_options_write` (2) — real functions;
- `__tcp_v4_send_check` is inlined into `tcp_v4_send_check` and
  `tcp_v4_send_synack` — the digest hook is therefore `tcp_v4_send_check` plus a
  ported `tcp_v4_send_synack`;
- `tcp_v4_send_reset`, `tcp_v4_send_ack` — reply signing; indirect calls land
  on `.cfi_jt` stubs that branch to the function entry, so patching the entry
  intercepts them;
- prologues start with `paciasp` / shadow-call-stack push (no PC-relative
  instruction in the leading 5–12 words), so a copied-prologue trampoline is
  valid; patching uses `aarch64_insn_patch_text()` (stop_machine_cpuslocked →
  SMP-safe, proven with `allow_smp=1` on the 4-vCPU QEMU gate and the device).

Ported from the newest 7.4 sources: MD5 core (`md5_ctx`), the MD5 branches of
the four option functions (MD5 option first, timestamps disabled on SYN,
SYN-ACK `tstamp_ok &= !sack_ok`, SACK space accounting), hashing (pseudo header
+ 20-byte TCP header with check=0 + payload + key bytes — 7.4 hashes the key
bytes without a keylen prefix), the 7.4 inbound rules (malformed auth header,
key without MD5, MD5 without key, digest mismatch → drop) implemented in a
netfilter `NF_INET_LOCAL_IN` hook, reset/ACK/SYN-ACK signing, and
`sk_nocaps_add(sk, NETIF_F_GSO_MASK)` for signed sockets.

Control surface: `/proc/tcp_md5` (0600) — `add <lport|*> [<laddr>]
<raddr>[/<prefix>] <key|hex:…>`, `del`, `flush`, `enable`, `disable`, `0`;
the module is inert until `enable` (needs `insmod tcp_md5.allow_patch=1`;
`allow_smp=1` when `num_online_cpus() > 1`), and `disable` restores all eight
patched instructions.

Gate `tests/qemu_tcp_md5_gate.sh` (loopback, single vCPU): enable → 8/8
trampolines patched; plain TCP while active works (`connected=1 data=ok`);
matching keys → handshake + data `tx_signed=10 rx_ok=10`; wrong key →
`connected=0 rx_bad=1`; unsigned to a keyed port → `connected=0 rx_missing=1`;
MD5 from an unkeyed tuple (`127.0.0.2`) → `connected=0 rx_unexpected=1`;
`disable` → hooks restored, plain TCP works, counters frozen.
SMP stress gate: `enable` on 4 vCPUs under a forked stressor → PASS.
Device: `enabled rc=0 hooks_patched=8`, `md5-socket-ok`, `tx_signed=19
rx_ok=20`, bad key dropped `rx_bad=2`, disable + plain loopback ok.

Boundaries of `tcp_md5`: IPv4 only; MD5 only (TCP-AO / RFC 5925 is a separate
subsystem, not ported); keys live in a module table keyed by
(lport, laddr?, raddr/prefix) because the 5.10 `struct tcp_sock` has no
`md5sig_info` field when the config is off; cgroup-BPF TCP header-option
programs are delegated to the original kernel option builder when no MD5 key
applies to the socket, and the conflict (BPF hdr-opt flag + MD5 key) is
counted.

---

## Gate summary (2.1.1)

| gate | result |
|---|---|
| `tests/qemu_probe_gate.sh` | **21/21 PASS** |
| `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG) | **20/20 PASS** (incl. `tcp_md5` enabled via stop_machine) |
| `tests/qemu_mglru_modes_gate.sh` | **PASS** (modes 0–5) |
| `tests/qemu_cachestat_gate.sh` | **PASS** (7.4 `filemap_cachestat` port) |
| `tests/qemu_tcp_md5_gate.sh` | **PASS** (own RFC 2385 MD5SIG) |
| `tests/qemu_mglru_gate.sh`, `qemu_ktramp_gate.sh`, `qemu_vmscan_hook_gate.sh`, `qemu_vmscan_memcg_gate.sh`, `qemu_vmscan_stack_gate.sh` | PASS (previous run kept in `evidence`) |
| device `tests/device_deep_test.sh` (18 modes, boot `72a72194`) | **18/18 PASS** (old_mglru, damon_ctl, cachestat_mod, tcp_md5, vma_wrap, sched_policy, landlock_mod, alloc_tag, tcp_track, old_ktramp, old_vmscan, old_kpatch, old_kpaniclog, tracker:memcg_track, tracker:lsm_track, tracker:sched_track, tracker:vma_track, tracker:iouring_track); `syscall_track` checked manually: 31 lines, `unresolved=31` |
| `tools/audit_hook_safety.mjs` | `files=22 violations=0 warnings=0` |

## Backport queue (post-2.1.1 work items, owner per item)

`CONFIG_*=n` on the vendor kernel is **not** a boundary for this project: the
CFI runtime entry exists precisely so a missing config does not matter
(`tcp_md5` ships a full RFC 2385 port at `CONFIG_TCP_MD5SIG=n`). Each item
below is therefore planned as a module backport from 7.4 sources, gated in
QEMU like every other module — not as a structural limit.

| area | owner module | mechanism to port from 7.4 |
|---|---|---|
| `lru_gen` lists in `mm/vmscan.c` | `ktramp`/`vmscan_hook` | runtime generation lists + eviction scanner mirroring `sort_folio`/`lru_gen_shrink_lruvec` decisions (Stage N already ports the decision core) |
| `mm/vma.c` split/merge lifecycle | `vma_wrap`/`vma_track` | per-mm VMA registry with `can_vma_merge_*`/`is_mergeable_*` decisions, split/trim/modify accounting on mmap/munmap/mprotect/mremap/brk |
| `mm/alloc_tag.c` codetag | `alloc_tag` | tag-scoped accounting keyed by allocation site (runtime codetag table over the caller-LR slots) |
| `sched_ext` | `sched_track`/`sched_policy` | BPF-scheduler-shaped policy surface (ops table + dispatch decisions) as a runtime module |
| Landlock domains/rulesets | `landlock_mod` | own ruleset/domain tables (`restrict_me` semantics) enforced at the same LSM hooks |
| 31 new 7.4 syscalls | `syscall_track` | own syscall-table registration of the missing wrappers (ports of the 7.4 handlers), inventory first |
| `tcp_md5`: IPv6, TCP-AO | `tcp_md5` | IPv6 option builders + RFC 5925 TCP-AO alongside MD5 |
| `kpaniclog` hardware capture | `kpaniclog` | own reserved-memory/block panic capture independent of pstore/ramoops config |
| `cachestat_mod` shmem `nr_recently_evicted` | `cachestat_mod` | own eviction shadow tracking for shmem pages (5.10 has no `swap_cache_get_shadow`) |

Verdict: **21/21 modules implement 100 % of their documented engineering
intent in v2.1.1 and are proven by gates**; the queue above is the next
backport wave, each item owned by its module and gated the same way.
