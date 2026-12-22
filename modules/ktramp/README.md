# ktramp — F-001 full-function trampoline + MGLRU policy (experimental)

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `ktramp` |
| version | `1.6.0` |
| status | experimental |
| artifact sha256 | `c9ebea2683238227c36db5858531ee5a1908ca3da5c83ccc55988e2effdeae18` |
| gate | `tests/qemu_ktramp_gate.sh` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

Replaces `get_scan_count` with a module wrapper through a copied-prologue trampoline:
7 prologue instructions are copied into an executable page with a branch back to
`target+28`, and the target entry is patched to `b wrap`. The wrapper records the
`lruvec`, calls the trampoline (original code still runs) and applies the MGLRU policy to
`nr[]`: per-memcg generation clock (`seq`/`min`/`window`), resident generation histogram,
hot-page bloom filter, tiered generation scan and the `min_ttl` floor. Also attaches the
`android_vh_shrink_node_memcgs` tracepoint and registers kprobes on
`mark_page_accessed`, `workingset_eviction`, `workingset_refault`.

## Control surface

```sh
# load with allow_patch=1 on a single-CPU QEMU (-smp 1)
echo 2 > /proc/ktramp     # policy mode 2 (3 = tiered); SMP refused unless allow_smp=1
echo 0 > /proc/ktramp     # restore first instruction (always allowed)
cat /proc/ktramp          # patched, policy, calls, refaults, res/min/win/ttl, bloom, branches
```

## Build and gates

- build: `tools/build_unified_module.sh` (target `ktramp`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked load)
- device: `tests/device_deep_test.sh` (one module per call, synced breadcrumb)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU gates: `tests/qemu_ktramp_gate.sh` (Stage E regimes), Stage K/L/M/N gates,
  `tests/qemu_probe_gate.sh` + `tests/qemu_smp_stress_gate.sh` PASS.
- Device (2026-12-21): `tests/device_deep_test.sh old_ktramp` PASS — SMP patch refused
  (rc=1, `patched=0`), module reloaded with defaults; active kprobes work
  (`acc=11475`).
- 2.1.0 fixes: `ek_reg`/`rk_reg` unregister flags (no unregister of a failed probe),
  `allow_smp=0` SMP guard, write handler returns the original count.

## Limits

- **SMP safety:** text patch refused on SMP unless `allow_smp=1`; default
  `allow_patch=0` refuses enable writes (restore/off still works). QEMU-only probe on
  real hardware.
- Fidelity gap report: `docs/MGLRU-PARITY.md`.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).

---

## Stage records (kept from earlier releases)

## Mechanism

```
get_scan_count (kernel)                module wrapper
+--------------------------+          +---------------------------+
| b  wrap            <-- patched       | calls++                   |
| ... 7 insns copied ...   |          | lv_touch(lruvec)          |
+--------------------------+          | tramp_fn(...)  ---------->+
                                      | if (policy) nr[2]=nr[3]=0 |
                                      +---------------------------+
trampoline page (module_alloc + set_memory_x):
  <7 original instructions> ; b get_scan_count+28
```

1. Resolve `get_scan_count`, `kallsyms_lookup_name`,
   `aarch64_insn_patch_text_nosync`, `module_alloc`, `set_memory_x`,
   `__flush_icache_range` through kprobe.
2. Allocate one executable page, copy the first **7 instructions** of the target
   into it, append an unconditional branch back to `target + 28`, flush the
   icache and mark the page executable.
3. Patch the target's first instruction with `b wrap` (26-bit immediate, ±128 MiB).
4. The wrapper counts calls, records the `lruvec` in a small side table, calls
   the trampoline (so the original code still runs), optionally applies a policy
   to `nr[]`, and returns.
5. `echo 0 > /proc/ktramp` restores the original first instruction.

## Observed (QEMU, exact stock Image)

Gate: [`tests/qemu_ktramp_gate.sh`](../../tests/qemu_ktramp_gate.sh) —
ext4 file through `loop0`, 345 MiB anonymous pressure, poll `pgscan_file`.

```
=== KTRAMP cold ===
ktramp ... patched=1 policy=1 nr_calls=105 seq=105 win=2 min=105
res=30587,0,0,0   branch=0,0,0,2,0,0,103,0,0   yc=0/331   pre20=371 delta20=2
PASS cold: policy=1 nr_calls>0 branch6/7 (0/103)
PASS y80: branch6=91 delta20=252 pre20=487 (>=40%)
PASS t5: branch1=25 delta20=5117 pre20=5117 (100%)
PASS a80: branch8=109 (old evictions -> full scan)
PASS a10: branch9=63 delta20=376 pre20=737 (>=40%)
PASS ref: branch2=74 tdist=848
PASS restore: patched=0 rmmod_rc=0 proc_gone=1 module_gone=1
PASS ktramp Stage E gate
```

Artifact: `ktramp.ko`, sha256
`c9ebea2683238227c36db5858531ee5a1908ca3da5c83ccc55988e2effdeae18`.

The wrapper is entered by genuine reclaim; the Stage E policy then makes a
generation-tier decision: cold pages get the full scan (branch 7), a young
working set is protected (branch 6, 51.7% suppression under `y80`), a small
refault distance zeroes file scans (branch 1, 100% under `t5`), and a real
refault halves them (branch 2, `tdist=848`). Stage G adds adaptive ttl
(`ttl=2..4`) and the eviction-age branches 8/9 (`a80`/`a10`). Restore and
unload are proven in the same gate.

## Stage K — per-memcg resident generation histogram

`mark_page_accessed` / `workingset_eviction` maintain a per-memcg 4-bucket
resident histogram (`mgres`). Each scan epoch shifts bucket `i` to `i+1`
(bucket 3 saturates), so a bucket index is the page's age in generations;
`min_seq` is derived from the oldest non-empty bucket and
`window = max_seq - min_seq` feeds the refault threshold together with the
adaptive ttl. Readback adds `res=`, `min=`, `win=`. Without the shift the
histogram is degenerate (accesses only ever land in bucket 0, `min_seq == seq`).

Gate: `tests/qemu_ktramp_stagek_gate.sh` (cold + refault boots) enforces
`min_seq in [seq-3, seq]`, a non-empty histogram, `window >= seq - min_seq`
and, on the cold boot, `min_seq < seq` (the aging proof).

## Stage L/M — bloom hot-page filter, tiered generations, min_ttl

Mode 3 adds the three MGLRU mechanisms that were still missing:

- **Hot-page bloom filter.** Every memcg keeps four 64-bit filters, one per
  generation bucket. `mark_page_accessed` sets the page bit in bucket 0 and the
  filters rotate with the histogram, so a hit at eviction time means "this page
  was hot in that generation" (`bloom=set,hit,miss,rot`).
- **Tiered generation scanning.** The decision is driven by the oldest resident
  generation: hot evictions (`hit >= 60%`) protect the working set (branch 10),
  cold evictions (`hit < 40%`) take the full scan of the oldest generation
  (branch 11).
- **`min_ttl` floor.** A generation younger than `min_ttl_ms` (default 1000 ms,
  settable with `m<ms>` on `/proc/ktramp`) is not evicted yet; pressure inside
  that window is deferred (branch 12, `ttlfloor` counter).

Gate: `tests/qemu_ktramp_stageL_gate.sh` proves, in one boot, the bloom
population/rotation and the tiered branch with the floor disabled (`m0`), then
the 60 s floor deferral (`m60000`, branch 12 and `ttlfloor` growth), then
restore/unload.

## Stage N — 7.4 lru_gen semantic clock (mode 4)

Mode 4 runs the 7.4 decision core from `mm/vmscan.c` / `mm/workingset.c`
(pure helpers in `ktramp_policy.h`, unit-tested in `tests/test_policy.c`):

- `should_run_aging()` gates `inc_max_seq()`; `inc_min_seq()` /
  `try_to_inc_min_seq()` advance the oldest empty generation under the
  anon/file coupling window (`MAX_NR_GENS=4`, `MIN_NR_GENS=2`).
- Eviction tokens (`min_seq` at eviction, keyed by the 5.10 shadow
  timestamp) drive `lru_gen_test_recent`: recent iff
  `abs_diff(max_seq, token) < MAX_NR_GENS` -> working set protected.
- `lruvec_is_reclaimable()`: the oldest evictable generation is scanned only
  after `timestamps[gen] + min_ttl`; otherwise the scan is deferred
  (branch 12). Accesses tag pages with their generation (`eseq` table).
- Measured refault distance `0` is a real refault (`has_d`/`lvhas` flag);
  the 5.10 shadow eviction timestamp decodes with shift 18
  (`EVICTION_SHIFT`, `xa_to_value >> 1`).

Readback: `sem=inits,aged,recent,stale,ttl_defer seqmax= seqmin=a/f`.
Gate: `tests/qemu_ktramp_stageN_gate.sh` (clock advance + window invariant
under real reclaim, 32 refaults classified recent, 60 s `min_ttl` deferral,
restore/unload).

## What this proves, and what it does not

**Proves:** a whole kernel function can be redirected to module code that still
calls the original implementation, then restored. That is the mechanism a 7.4
`vmscan` backport needs.

**Does not prove:**

- SMP safety on a live device — the module prefers `aarch64_insn_patch_text`
  (stop_machine) when the symbol resolves and falls back to `_nosync`; the QEMU
  gate runs `-smp 1`, so live SMP load testing is still required.
- branch reachability beyond ±128 MiB (checked, `-ERANGE` otherwise);
- full MGLRU parity: the policy runs at `get_scan_count`; a custom reclaim path
  is composed from `kpatch`/`ktramp`/kprobe hooks and side tables, not from a
  vmscan rebuild. Mode 4 ports the 7.4 generation-clock *decisions*; the
  per-generation LRU lists inside `mm/` remain kernel-build work
  (see `docs/BACKPORT-7.4.md`).

## Panic safety (2026-11-11)

The vendor kernel builds with `CONFIG_UBSAN_TRAP=y` (`-fsanitize-undefined-trap-on-error`)
and `panic_on_oops=1`, so any out-of-bounds index in this module becomes
`brk #0x5512` -> oops -> **panic and reboot**. A QEMU log from the a10/a80
regimes shows exactly that (`Internal error: BRK handler: f2005512`,
`pc wrap+0x738`), while the counter gate still reported PASS because it never
grepped for the oops.

Mitigations in this module:

- every per-memcg (`mg_*`) and per-lruvec (`lv_*`) array access goes through
  `mg_idx()` / `lv_idx()`, which clamp a bad index and count it instead of
  indexing out of bounds;
- `/proc/ktramp` reports `oob=<mg>,<lv>` — the next run tells which domain
  produced the bad index without a crash;
- `allow_patch=0` by default: a plain `insmod` cannot patch kernel text;
- text patching requires `aarch64_insn_patch_text` (stop_machine) and drains
  in-flight callers before unload;
- `tests/qemu_ktramp_gdb_gate.sh` proves the patched entry with gdb.

Root cause found with r2 on the crashing `.ko`: the trap was the **branch 9**
path of `kt_policy_nr` (`0x6bd0 mov w12, wzr` -> `0x6c1c cbz w12 -> brk #0x5512`),
because the out-parameter was written inside every branch. `kt_policy_nr` now
computes the decision once and writes `*branch` exactly once on every path.
Verified with `tests/qemu_ktramp_a10_probe.sh`: `branch=0,0,0,0,0,0,0,0,142,...`
(branch 9 taken 142 times), `oob=0,0`, no `BRK handler`/panic in the guest.

## Safety

- **`allow_patch` opt-in.** `insmod ktramp.ko` alone only resolves symbols,
  registers kprobes and creates `/proc/ktramp`; it cannot patch kernel text.
  Patching requires `insmod ktramp.ko allow_patch=1` and then a policy write.
  `0`/`1` writes (restore/detach) always work.
- **stop_machine only.** `patch_on` refuses to patch unless
  `aarch64_insn_patch_text` (stop_machine) resolves; the nosync variant is never
  used on a live hot function.
- **In-flight drain.** `wrap` counts callers; `rmmod` restores the entry and
  waits for the count to reach zero before the module text can be freed.
- **gdb gate.** `tests/qemu_ktramp_gdb_gate.sh` attaches gdb to the QEMU
  gdbstub, breaks at the patched address, single-steps the branch and asserts
  the PC lands at the branch destination with no panic.

## Safety

QEMU only. Never `rmmod` while `patched=1`; disable policy (`echo 0`) first and
confirm the restore in `/proc/ktramp`. A wrong patch or a bad trampoline copy
panics the kernel.

## Build

```sh
KB_MODULE_SRC=$PWD/modules/ktramp KB_MODNAME=ktramp \
  tools/adapt_kernel.sh --profile profiles/rmx3709-5.10.236/profile.env

KB_IMAGE=$HOME/tmp/kernel_Image.bin KB_KO=$PWD/modules/ktramp/ktramp.ko \
  bash tests/qemu_ktramp_gate.sh
```
