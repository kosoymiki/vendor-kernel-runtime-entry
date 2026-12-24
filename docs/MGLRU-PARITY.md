# MGLRU parity report — runtime backport vs 7.4

Scope: what of 7.4 MGLRU is reproduced by the runtime modules (`ktramp`,
`mglru_probe`, `kpatch`, `kbootstrap`) on the vendor 5.10.236 kernel, what is
approximate, and what cannot be reproduced without rebuilding vmscan.

Method: each row compares the 7.4 mechanism (source: `mm/vmscan.c`,
`mm/workingset.c`, `Documentation/admin-guide/mm/multigen_lru.rst`) with the
code in `modules/ktramp/` and the QEMU gate output. Statuses are evidence-based,
not claims.

Status legend: **exact** — same algorithm/data; **approximate** — same decision
with a runtime substitute; **partial** — only part of the mechanism; **absent
as structure** — the data structure is not replaced (side table instead).

| mechanism | 7.4 | runtime implementation | status |
|---|---|---|---|
| per-memcg generation state | `lru_gen_folio` with `min_seq/max_seq` | `mgseq/mgwin` per memcg from `android_vh_shrink_node_memcgs` | approximate |
| generation clock | advances when a generation is created | **Stage N (mode 4):** 7.4 `should_run_aging()` gates `inc_max_seq()`; `inc_min_seq()`/`try_to_inc_min_seq()` advance the oldest empty generation under the anon/file coupling window; `timestamps[]` stamped per generation. Older E/F/K modes keep the scan-epoch clock (`window=min(seq,2)`) | **exact decision**, runtime-fed state |
| page generation storage | folio flags / generation lists | side table `page -> seq` (8192 entries, hash) | approximate |
| young/cold classification | membership in generation lists | page `seq` equals current epoch → young, else cold | approximate |
| eviction age histogram | generation stats | 4-bucket `ev_age` (0,1,2,3+) per memcg | approximate |
| refault distance | shadow timestamp vs `nonresident_age` | identical: `shadow >> 18` (xa_to_value `>> 1`, workingset bit, memcg id 16 = EVICTION_SHIFT 18; corrected in Stage N from an off-by-one `>> 19`), `lruvec+96`, 46-bit mask | **exact** |
| refault threshold | compared to `max_seq - min_seq` | **Stage N (mode 4):** 7.4 `lru_gen_test_recent` rule — eviction token = `min_seq` at eviction, recent iff `abs_diff(max_seq, token) < MAX_NR_GENS`; older modes keep `32 * window` (page counts) | **exact 7.4 rule** in mode 4 (window-scaled legacy in modes 2/3) |
| adaptive `min_ttl` | ms-based `min_ttl_ms` | ttl 2..4 from refault/eviction thrash | approximate |
| hot-page bloom filter | `lru_gen` bloom filters | per-memcg 4x64-bit filters, rotated with the histogram; hit/miss counters | approximate (64-bit filter per generation, not per-tier) |
| tiered generation scanning | oldest-generation-first scan | branch 10/11 driven by oldest resident generation + bloom hit ratio | approximate (scan counts, not list walking) |
| `min_ttl` floor | `min_ttl_ms` generation floor | **Stage N (mode 4):** 7.4 `lruvec_is_reclaimable` — `timestamps[gen(oldest evictable)] + min_ttl` vs `jiffies` (wrap-safe), branch 12; older modes use epoch age from `jiffies`, `m<ms>` control | **exact rule** in mode 4 (epoch age in modes 2/3) |
| per-generation resident histogram | `lru_gen` list sizes | per-memcg 4-bucket resident counts, aged one bucket per scan epoch (bucket 3 saturates); `min_seq` from the oldest non-empty bucket | approximate (4-bucket resolution, no per-page generation tags) |
| per-generation LRU lists | `lru_gen` lists | module sorts the kernel's inactive lists into 4 age buckets, oldest-first, under `lru_lock`; no `lru_gen` structures | approximate (real list order) |
| folio paths | multi-order folios | head-page normalization in the module tables; QEMU produces no compound LRU pages (r2-proven vendor THP/CHP init gate) | partial (unit-tested) |
| text patch / SMP safety | n/a | `aarch64_insn_patch_text` (stop_machine), restore | **exact** |
| per-memcg scan entry (`shrink_node_memcgs`) | direct call | module trampoline at entry; priority boost; per-node/memcg interception | **exact entry point** |
| custom `shrink_lruvec` (vmscan entry) | source rebuild | `vmscan_hook`: module function replaces `shrink_lruvec`, calls kernel `shrink_active_list`/`shrink_inactive_list` | **exact entry point**, approximate loop |
| observability | tracepoints | kprobes + vendor tracepoint; counters in `/proc` | **exact** |

## What the gates prove

- **Stage A/B:** reclaim-path kprobes register 6/6 (`reg=1 err=0`) and fire
  under real reclaim; mode 5 rewrites `scan_control.priority` (`changed=55/84`,
  `gt0=55`, `zero=84`).
- **Stage E/F:** per-memcg generation and scan-epoch clock; cold cache takes
  the full-scan branch; `y80` protects the working set (~50.6%); `t5` zeroes
  file scans (100%); real refault activates the page (branch 1, true
  distance <= 32 after the Stage N shadow-shift correction); restore and
  unload are clean.
- **Stage G:** adaptive ttl 2..4 from thrash, 4-bucket eviction age, branches
  8/9 (old evictions → full scan, young evictions → protect).
- **Stage N (M5 semantic port):** 7.4 generation clock under real reclaim —
  `sem=1,3,32,0,0` (one init, three `inc_max_seq` advances, 32 refaults
  classified recent), `seqmax=6 seqmin=3/3` (MAX_NR_GENS window holds),
  min_ttl 60000 ms defers 793 scan decisions (branch 12), restore + unload
  clean.

## Gap list (explicit)

1. **No `lru_gen` lists.** The list *structures* are not replaced; the runtime
   uses side tables plus a custom `shrink_lruvec` (`vmscan_hook`) that sorts the
   kernel's own inactive lists into age buckets (oldest-first) and calls the
   kernel scanners. The ordering is MGLRU-like; the storage is still the
   kernel's lists, not `lru_gen`.
2. **Clock storage, not semantics (Stage N closed the semantics).** Mode 4
   advances `max_seq` only through the 7.4 `should_run_aging()` /
   `inc_max_seq()` / `inc_min_seq()` conditions with per-generation
   `timestamps[]`; the state is still fed from reclaim hooks, so emptiness is
   a resident-count map (`nr_pages`) instead of `lru_gen` lists.
3. **Refault threshold (closed in mode 4).** Mode 4 classifies a refault with
   the 7.4 `lru_gen_test_recent` generation distance (`abs_diff(max_seq,
   token) < MAX_NR_GENS`) using a token table keyed by the shadow eviction
   timestamp; the token is not physically packed into the 5.10 shadow (no
   bits left), so it is a module side table. Modes 2/3 keep the legacy
   window-scaled page-count threshold.
4. **`min_ttl` (closed in mode 4).** `lruvec_is_reclaimable` compares
   `timestamps[oldest evictable gen] + min_ttl` against `jiffies`; modes 2/3
   keep the adaptive 2..4 window plus the epoch-age floor.
5. **Folio tails.** `isolate_lru_pages` rejects tail pages
   (`mm/vmscan.c:1953`), so eviction/refault probes always receive head pages;
   the tail→head normalization is unit-tested, not exercised by QEMU.
6. **Functional parity, not a source rebuild.** The modules implement the
   MGLRU mechanism set outside `mm/` — shadow generation tags, the resident
   histogram and `min_seq` clock, hot-page bloom filters, tiered generation
   scanning, the `min_ttl` floor and the refault window — by hooking/replacing
   functions (`kpatch`, `ktramp`, kprobes) and never modifying the kernel
   image. The runtime `lru_gen` list backport (module-owned generation
   lists + eviction scanner) is the next wave after Stage N.

## Evidence map

| stage | document | gate |
|---|---|---|
| A/B | `docs/MGLRU.md` | `tests/qemu_mglru_gate.sh` |
| C/D | `docs/MGLRU-STAGE-E.md` | `tests/qemu_ktramp_gate.sh` |
| E | `docs/MGLRU-STAGE-E.md` | `tests/qemu_ktramp_gate.sh` |
| F | `docs/MGLRU-STAGE-F.md` | `tests/qemu_ktramp_gate.sh` |
| G | `docs/MGLRU-STAGE-G.md` | `tests/qemu_ktramp_gate.sh` |
| K (resident clock) | `docs/MGLRU.md` | `tests/qemu_ktramp_stagek_gate.sh` |
| vmscan entry | `docs/VMSSCAN-HOOK.md` | `tests/qemu_vmscan_hook_gate.sh` |
| gdb entry proof | `docs/MGLRU.md` | `tests/qemu_ktramp_gdb_gate.sh` |
| N (M5 semantics) | `docs/MGLRU.md` | `tests/qemu_ktramp_stageN_gate.sh` |

The 5.10 → 7.4 file/LOC delta and the feature matrix are in
[`BACKPORT-7.4.md`](BACKPORT-7.4.md).
