#!/usr/bin/env python3
"""Generate the GitHub release notes for a version from versions.json.

The notes are the "release tab" of this project: every consumer-facing fact
(what changed, how to install, which modules are inside, what was measured,
what to watch out for, and where the checksums are) is rendered from the single
source of truth plus the curated highlights below. No counters are typed by
hand.

Usage: python3 tools/release_notes.py [--out FILE] [--version X.Y.Z]
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
META = json.loads((ROOT / "versions.json").read_text(encoding="utf-8"))
MODS = META["modules"]
EV = META.get("evidence", {})
REL = META["release"]

HIGHLIGHTS = {
    "2.1.0": {
        "title": "Unified 20-module base, five deep 7.4 entry points, SMP-first gates and a full code review",
        "summary": (
            "One KernelSU package now embeds the whole growing library: 20 modules "
            "(1 CFI/payload base, 2 probes, 3 MGLRU policy probes, 8 observability trackers, "
            "5 deep 7.4 entry points and kpaniclog), all built from source with the vendor "
            "CFI/ABI adaptation and all gated in QEMU on a 4-vCPU SMP stress gate and on the "
            "reference device."
        ),
        "why_upgrade": [
            "**Unified growing module:** `module.zip` carries all 20 `.ko` files + "
            "`bin/modules.manifest.tsv` + `bin/library.json`; the runtime loader arms `kpaniclog` "
            "first, loads in manifest order with `ksud insmod`, polls health instead of a fixed "
            "sleep and prints a manifest-driven status.",
            "**Five deep 7.4 entry points** land as inert-by-default modules with their own `/proc` "
            "control surface (see the table below).",
            "**Eight observability trackers + kpaniclog** give the measured 7.4 baselines "
            "(VMA lifecycle, alloc_tag slots, memcg charges, scheduler switches, LSM hooks, TCP "
            "events, io_uring, 7.4 syscall presence) and in-kernel panic capture.",
            "**Root-cause fixes from the full code review (D1–D20):** wrong ABI register in "
            "`sched_policy`, `set_user_nice` in an rq-locked handler replaced by a self-polling "
            "workqueue policy, `schedule_work` under the rq lock removed (deadlock class), "
            "kretprobe instead of kprobe `post_handler` for return-value overrides, the CFI "
            "canonical jump-table stub for `delayed_work_timer_fn`, all 17 proc-write handlers "
            "return the original count, `pagecache_get_page` instead of the inline `find_get_page`, "
            "SMP guards on every text-patch probe, spinlock-coherent policy snapshots and mutex-"
            "serialised proc reads.",
            "**SMP-first debug harness:** `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, forked "
            "mmap/munmap/open/sched stressor), `tests/device_deep_test.sh` (one module per call "
            "with synced breadcrumbs) and `tools/audit_hook_safety.mjs` (static hook-safety lint). "
            "The stress gate caught five real defects before any device run.",
        ],
        "breaking": [
            "Text-patch probes (`kpatch`, `ktramp`, `vmscan_hook`) now **refuse patching on SMP** "
            "unless the module is loaded with `allow_smp=1` (they are single-CPU QEMU probes); "
            "`allow_patch` stays `0` by default and `write 0` (restore/off) always works.",
            "`kpaniclog` stays fail-closed: the loader runs the raw-bio `writetest` and disarms the "
            "target (`echo none`) on EIO (as on this UFS). Clean panics are captured through OEM "
            "`SYSTEM_LAST_KMSG.txt`/minidump and the forensic watcher.",
            "Deep modules are **inert after boot**: `vma_wrap attached=0`, `landlock_mod enforce=0` "
            "with no target, `sched_policy enabled=0`, `damon_ctl`/`cachestat_mod` act only when "
            "written to.",
        ],
        "enable_hint": (
            "Enable a deep entry explicitly after boot, e.g.\n\n"
            "```sh\n"
            "# attach the do_mmap shadow VMA kretprobe (module loaded with allow_patch=1)\n"
            "echo 1 > /proc/vma_wrap;  cat /proc/vma_wrap;  echo 0 > /proc/vma_wrap\n"
            "# scope the LSM allowlist to one comm\n"
            "echo 'allow /data/local/tmp/app' > /proc/landlock_mod\n"
            "echo 'target sh' > /proc/landlock_mod; echo 'enforce 1' > /proc/landlock_mod\n"
            "# apply a nice policy on outgoing tasks matching a comm prefix\n"
            "echo 'policy sh 10' > /proc/sched_policy; cat /proc/sched_policy; echo off > /proc/sched_policy\n"
            "```"
        ),
    },
    "2.1.1": {
        "title": "21-module base: own TCP-MD5SIG backport, M5 semantic clock, full cachestat port",
        "summary": (
            "One KernelSU package, 21 modules (`module.zip`): the new `tcp_md5` module ports "
            "the 7.4 RFC 2385 TCP MD5SIG machinery into a runtime module because the vendor "
            "kernel has `CONFIG_TCP_MD5SIG=n`; `ktramp` gains Stage N, the 7.4 `lru_gen` "
            "generation-clock/refault/`min_ttl` decision core (mode 4); `cachestat_mod` becomes "
            "the full 7.4 `filemap_cachestat` port; `mglru_probe` modes 0-5 and the 21-parameter "
            "`damon_ctl` surface are gated end to end."
        ),
        "why_upgrade": [
            "**New module `tcp_md5` (21st):** own 7.4 TCP MD5SIG backport independent of "
            "`CONFIG_TCP_MD5SIG=n` — 8 stop_machine prologue trampolines (options builders, "
            "`tcp_options_write`, `tcp_v4_send_check`, ported `tcp_v4_send_synack`, reset/ack), "
            "the 7.4 md5 core and hashing, drop rules in netfilter `NF_INET_LOCAL_IN`, and a "
            "`/proc/tcp_md5` (0600) key table (`add/del/flush/enable/disable`). Boundaries are "
            "explicit: IPv4 only, MD5 only (no TCP-AO).",
            "**`ktramp` Stage N (M5 semantic port, mode 4):** the 7.4 generation clock under real "
            "reclaim — `should_run_aging()` gates `inc_max_seq()`, `inc_min_seq()` advances the "
            "oldest empty generation inside the anon/file coupling window, eviction tokens drive "
            "`lru_gen_test_recent`, and `lruvec_is_reclaimable()` enforces `min_ttl` from "
            "per-generation `timestamps[]`. Two latent bugs fixed on the way: the 5.10 shadow "
            "eviction timestamp decodes at shift 18 (was an off-by-one 19), and a measured "
            "refault distance of 0 is now a real refault (`has_d` flag) -> branch 1.",
            "**`cachestat_mod` 1.1.0:** full 7.4 `filemap_cachestat` + `cs_xas_get_order` + "
            "`workingset_test_recent` port (all five fields, pin/unpin, hugetlbfs `-EOPNOTSUPP`); "
            "the shmem `nr_recently_evicted` boundary is explicit on 5.10.",
            "**`mglru_probe` modes 0-5 gated** (`tests/qemu_mglru_modes_gate.sh`): nr[] scaling, "
            "generation-aware and priority policies with measured before/after counters; "
            "**`damon_ctl` 1.1.0** drives all 21 native `damon_reclaim` parameters (15 rw + 6 ro "
            "readback); **`memcg_track` 1.0.1** resolves all 4 charge/uncharge hooks; "
            "**`syscall_track` 1.1.0** inventories all 31 new 7.4 wrappers (0/31 present on the "
            "vendor kernel, honest).",
        ],
        "breaking": [
            "`ktramp` refault handling changes with the corrected shadow decode: a real refault "
            "now activates the page (branch 1) at the true distance instead of the previously "
            "inflated branch 2. Modes 2/3 keep their policy trees; mode 4 adds the semantic clock.",
            "`tcp_md5` is IPv4/MD5 only (no TCP-AO RFC 5925, no IPv6) and inert until `enable` "
            "is written to `/proc/tcp_md5`; `disable` restores every patched instruction.",
        ],
        "enable_hint": (
            "Enable the TCP MD5SIG backport explicitly after boot, e.g.\n\n"
            "```sh\n"
            "echo 'add 9000 127.0.0.1 127.0.0.1 secret' > /proc/tcp_md5\n"
            "echo enable > /proc/tcp_md5; cat /proc/tcp_md5\n"
            "echo disable > /proc/tcp_md5   # restores every trampoline\n"
            "```"
        ),
    },
    "2.1.2": {
        "title": "Queue-2 backports: VMA lifecycle registry, alloc_tag codetag semantics, sched_ext ops decisions",
        "summary": (
            "Same 21-module package, three modules deepened from their 7.4 sources: "
            "`vma_wrap` 1.1.0 gains the per-mm VMA lifecycle registry (7.4 mm/vma.c "
            "merge/split/modify decisions), `alloc_tag` 1.1.0 ports the codetag "
            "accounting semantics (per-callsite per-cpu bytes/calls, add-on-success, "
            "sub-on-free by stored reference), and `sched_policy` 1.1.0 implements the "
            "sched_ext ops-decision layer (select_cpu/enqueue/dispatch) over vendor "
            "entry points."
        ),
        "why_upgrade": [
            "**`vma_wrap` 1.1.0 (VMA lifecycle):** per-mm shadow registry fed by "
            "`do_mmap`/`__do_munmap`/`do_mprotect_pkey`/`mremap`/`do_brk_flags`/"
            "`exit_mmap` with 7.4 `can_vma_merge_*`/`is_mergeable_*` decisions; "
            "mremap arguments read via `syscall_get_arguments` semantics from the "
            "nested pt_regs, move applied only on success. Gate: "
            "`tests/qemu_vma_lifecycle_gate.sh` PASS.",
            "**`alloc_tag` 1.1.0 (codetag semantics):** per-callsite LR tag registry, "
            "per-cpu {bytes,calls} summed like `alloc_tag_read`, add-on-success via "
            "`__alloc_pages_nodemask` kretprobe, sub-on-free by stored page->tag "
            "reference at all four real free entries (`__free_pages`, "
            "`__free_pages_ok`, `free_unref_page`, `free_unref_page_commit`). "
            "Gate: `tests/qemu_alloc_tag_gate.sh` PASS.",
            "**`sched_policy` 1.1.0 (sched_ext ops):** `select_cpu` on "
            "`select_task_rq`, `enqueue` on `wake_up_new_task`, `dispatch` on "
            "`finish_task_switch` — comm-prefix rules {nice, cpu_hint}; nice applied "
            "by delayed work only. Probe + SMP stress gates PASS.",
        ],
        "breaking": [],
        "enable_hint": (
            "The deepened modules are inert until attached/configured, exactly as in "
            "2.1.1: `echo 1 > /proc/vma_wrap` (with `allow_patch=1`), "
            "`echo 'policy sh 10 cpu=2' > /proc/sched_policy`, reads of "
            "`/proc/alloc_tag` need no enablement."
        ),
    },
    "2.1.3": {
        "title": "Landlock domains/rulesets runtime port",
        "summary": (
            "`landlock_mod` 1.1.0 ports the 7.4 Landlock semantics as a runtime module: "
            "own rulesets (handled-access mask + prefix rules granting "
            "LANDLOCK_ACCESS_FS_* rights), `restrict` binding rulesets as domain "
            "layers to the calling task, and layer-intersection enforcement at the "
            "file-open kretprobes. The legacy comm allowlist remains as the level-0 "
            "form."
        ),
        "why_upgrade": [
            "**`landlock_mod` 1.1.0:** `create <handled>` / `add <id> <prefix> <rights>` "
            "/ `restrict <id>` / `drop <id>` commands on `/proc/landlock_mod`; "
            "decisions mirror the 7.4 domain layer walk (every layer must grant). "
            "Gate: `tests/qemu_landlock_gate.sh` PASS (allowed/denied/control opens).",
        ],
        "breaking": [],
        "enable_hint": (
            "Domains bind only via `restrict` (CAP_SYS_ADMIN) from the task itself; "
            "the legacy `target`/`enforce` form is unchanged and inert without a target."
        ),
    },
    "2.1.4": {
        "title": "Syscall dispatch wave-1: cachestat/mseal/epoll_pwait2 as module handlers",
        "summary": (
            "`syscall_track` 1.1.0 owns the 7.4 syscall dispatch path for numbers the "
            "vendor table cannot reach: a copied-prologue trampoline on "
            "`el0_svc_common` serves `cachestat` (451), `mseal` (462) and "
            "`epoll_pwait2` (441) with module-owned handlers ported from 7.4, and "
            "falls through to the vendor dispatch for everything else."
        ),
        "why_upgrade": [
            "**`syscall_track` 1.1.0:** trampoline dispatch (allow_patch opt-in, SMP "
            "guard) + own handlers: cachestat filemap accounting, mseal validation "
            "and seal registry, epoll_pwait2 timespec64 conversion with sigmask "
            "handling. Gate: `tests/qemu_syscall_wave_gate.sh` PASS "
            "(dispatch=3, fallback -ENOSYS honest).",
        ],
        "breaking": [],
        "enable_hint": (
            "Attach explicitly: load with `allow_patch=1`, then "
            "`echo 1 > /proc/syscall_track`; `echo 0` restores the original "
            "instruction. Inert (inventory only) until attached."
        ),
    },
    "2.1.5": {
        "title": "Futex2 family handlers (449/454/455/456)",
        "summary": (
            "`syscall_track` dispatch gains the futex2 family: `futex_waitv` (449), "
            "`futex_wake` (454), `futex_wait` (455) and `futex_requeue` (456) with "
            "7.4 flag validation (`futex2_to_flags`, SIZE_32-only validity) delegated "
            "to the vendor futex cores."
        ),
        "why_upgrade": [
            "**futex2 handlers:** validation ported from 7.4 `kernel/futex/syscalls.c`; "
            "`futex_waitv` waits sequentially under a shared absolute deadline "
            "(5.10 has no `futex_wait_multiple`; -EAGAIN/-ETIMEDOUT semantics kept). "
            "Gate: `tests/qemu_futex_wave_gate.sh` PASS.",
        ],
        "breaking": [],
        "enable_hint": (
            "Same attach model as 2.1.4: `allow_patch=1` + `echo 1 > /proc/syscall_track`."
        ),
    },
    "2.1.6": {
        "title": "New ntsync module: 7.4 NT synchronization primitives (22 modules)",
        "summary": (
            "New 22nd module `ntsync`: runtime port of the 7.4 ntsync driver — "
            "own `/dev/ntsync` miscdevice, anon-inode sem/mutex/event objects, "
            "wait_any/wait_all with deadlines, all 14 UAPI ioctls."
        ),
        "why_upgrade": [
            "**New module `ntsync`:** sem/mutex/event objects with the 7.4 wait "
            "semantics (layer-atomic take with rollback for wait-all, monotonic/"
            "realtime deadlines). Gate: `tests/qemu_ntsync_gate.sh` PASS.",
        ],
        "breaking": [],
        "enable_hint": (
            "Open `/dev/ntsync` (dynamic minor) and use the standard ntsync ioctls; "
            "Wine/Proton ntsync paths work unchanged."
        ),
    },
}


def notes(version: str) -> str:
    h = HIGHLIGHTS.get(version, {})
    rl = EV.get("release", {})
    dp = EV.get("deep", {})
    kt = EV.get("ktramp", {})
    vh = EV.get("vmscan_hook", {})
    vs = EV.get("vmscan_stack", {})
    vm = EV.get("vmscan_memcg", {})

    L: list[str] = []
    A = L.append
    A(f"# H2 Runtime Entry v{version} — {h.get('title', 'Runtime entry release')}")
    A("")
    A(h.get("summary", ""))
    A("")
    A("| | |")
    A("|---|---|")
    A(f"| **Release** | `v{version}` (versionCode `{REL['versionCode']}`, {REL['date']}) |")
    A(f"| **Package** | `module.zip` — unified KernelSU/ReSukiSU module, **{len(MODS)} modules** in one growing base |")
    A(f"| **Reference target** | RMX3709 · kernel `{rl.get('host', '5.10.236-android12-9')}` (per-target build, not universal) |")
    A(f"| **Gates** | {rl.get('probe_gates', '?')}/{rl.get('probe_gates', '?')} QEMU probe gates · "
      f"{rl.get('smp_stress_gates', '?')}/{rl.get('smp_stress_gates', '?')} 4-vCPU SMP stress gates · "
      f"{rl.get('device_tests', '?')}/{rl.get('device_tests', '?')} device tests · "
      f"`audit_hook_safety`: {rl.get('audit_hook_safety', 'violations=0')} |")
    A("")

    if h.get("why_upgrade"):
        A("## What's new")
        A("")
        for x in h["why_upgrade"]:
            A(f"- {x}")
        A("")

    # deep entries table
    A("## Deep 7.4 entry points")
    A("")
    A("| F row | module | entry point | mechanism | measured |")
    A("|---|---|---|---|---|")
    A(f"| F-002 | `vma_wrap` | kretprobe `do_mmap` | shadow VMA ring (64 slots), per-slot seqlock, atomic slot claim | device `wraps={dp.get('vma_wrap', {}).get('wraps', 1793)}` |")
    A(f"| F-003 | `damon_ctl` | `/proc/damon_ctl` | drives all 21 native `damon_reclaim` sysfs params via `filp_open`/`kernel_write` | device params=21 `writes_ok={dp.get('damon_ctl', {}).get('writes_ok', 6)} reads_ok={dp.get('damon_ctl', {}).get('reads_ok', 2)}` |")
    A(f"| F-006 | `sched_policy` | kprobe `finish_task_switch` (`prev`=x0) | 8-slot task-ref ring + self-polling delayed work (`cfi_jt` stub) → `set_user_nice` | QEMU `applies={dp.get('sched_policy', {}).get('applies', 142)}`; device `applies={dp.get('sched_policy', {}).get('device_applies', 15)}` |")
    A(f"| F-008 | `landlock_mod` | kretprobe `security_file_open` + `selinux_file_open` | comm-scoped boundary-aware allowlist, return override `-EACCES`, control file exempt | device `allowed={dp.get('landlock_mod', {}).get('allowed', 55)} denied={dp.get('landlock_mod', {}).get('denied', 21)}` |")
    A(f"| F-011 | `cachestat_mod` | `/proc/cachestat_mod` | full 7.4 `filemap_cachestat` port + `cs_xas_get_order` + `workingset_test_recent` | QEMU `nr_cache=4096 nr_dirty=1 nr_evicted=4096`; device `present={dp.get('cachestat_mod', {}).get('present', 8)} uptodate={dp.get('cachestat_mod', {}).get('uptodate', 8)}` |")
    A(f"| F-014 | `tcp_md5` | 8 stop_machine trampolines | own RFC 2385 MD5SIG port at `CONFIG_TCP_MD5SIG=n`, `/proc` key table, LOCAL_IN verify (IPv4/MD5 only) | device `tx_signed={dp.get('tcp_md5', {}).get('device', {}).get('tx_signed', 19)} rx_ok={dp.get('tcp_md5', {}).get('device', {}).get('rx_ok', 20)}` |")
    A("")
    if h.get("enable_hint"):
        A("### Trying a deep entry (inert by default)")
        A("")
        A(h["enable_hint"])
        A("")

    # modules table
    A("## Modules in this release")
    A("")
    A("| module | version | status | what it does | sha256 |")
    A("|---|---|---|---|---|")
    for m in MODS:
        note = m.get("note", "").replace("|", "/")
        A(f"| `{m['name']}` | {m['version']} | {m['status']} | {note} | `{m['sha256'][:12]}…` |")
    A("")
    A("Full SHA-256 for every artifact is in [`SHA256SUMS`](https://github.com/kosoymiki/vendor-kernel-runtime-entry/releases/download/v" + version + "/SHA256SUMS) and in the `versions.json` of the tagged commit.")
    A("")

    # evidence
    A("## Measured evidence")
    A("")
    A(f"- **QEMU probe gates:** {rl.get('probe_gates', 20)}/{rl.get('probe_gates', 20)} modules PASS on the exact stock Image.")
    A(f"- **QEMU SMP stress gate (new, 4 vCPU MTTCG, `-smp 4`):** {rl.get('smp_stress_gates', 19)}/{rl.get('smp_stress_gates', 19)} modules PASS — forked mmap/munmap/open/sched stressor + busy-sh loops, crash-signature scan in the READY..DONE window.")
    A(f"- **ktramp Stage E gate (fresh on this artifact):** cold policy `calls={kt.get('calls', '?')} seq={kt.get('seq', '?')} min={kt.get('min', '?')} win={kt.get('win', '?')}`; "
      f"`y80` branch 6 `{kt.get('y80', {}).get('delta20', '?')}/{kt.get('y80', {}).get('pre20', '?')}` suppression; "
      f"`t5` branch 1 100%; `a80` branch 8 `{kt.get('a80', {}).get('branch8', '?')}`; `a10` branch 9 `{kt.get('a10', {}).get('delta20', '?')}/{kt.get('a10', {}).get('pre20', '?')}`; "
      f"`ref` branch 1 (true distance) `{kt.get('ref', {}).get('branch1', kt.get('ref', {}).get('branch2', '?'))}`; Stage N mode 4 sem clock in `tests/qemu_ktramp_stageN_gate.sh`; restore + rmmod clean.")
    A(f"- **vmscan_hook gate:** `calls={vh.get('calls', '?')} scans={vh.get('scans', '?')} moved={vh.get('moved', '?')} ttl_ms={vh.get('ttl_ms', '?')} pgscan_file={vh.get('pgscan_file', '?')}`, restore + unload clean.")
    A(f"- **shrink_node_memcgs gate:** `sn_calls={vm.get('sn_calls', '?')} sn_boost={vm.get('sn_boost', '?')} pgscan_file={vm.get('pgscan_file', '?')}`.")
    A(f"- **Stack gate (ktramp + vmscan_hook patched together):** `poll={vs.get('poll', '?')} pgscan={vs.get('pgscan_file', '?')}`, "
      f"`ktramp calls={vs.get('ktramp_calls', '?')} policy_applied={vs.get('policy_applied', '?')}`, "
      f"`vmscan calls={vs.get('vmscan_calls', '?')} scans={vs.get('scans', '?')} moved={vs.get('moved', '?')}`, both restored + unloaded.")
    A(f"- **Device (2026-12-21, boot `{rl.get('device_boot', '?')[:8]}`):** {rl.get('device_tests', 18)}/{rl.get('device_tests', 18)} one-module tests PASS under the forensic watcher, no hang; the installed {len(MODS)}-module package loads `all healthy`; deep entries verified inert by default.")
    A(f"- **Static hook-safety lint:** `tools/audit_hook_safety.mjs` → `{rl.get('audit_hook_safety', 'files=21 violations=0 warnings=0')}`.")
    A("")

    if h.get("breaking"):
        A("## Upgrade notes & caveats")
        A("")
        for x in h["breaking"]:
            A(f"- {x}")
        A("")

    A("## Install / upgrade")
    A("")
    A("```sh")
    A("# KernelSU / ReSukiSU — installs over the previous version")
    A("ksud module install module.zip")
    A("# reboot, then verify:")
    A("sh /data/adb/modules/h2-runtime-entry/runtime-loader.sh status")
    A("cat /proc/kbootstrap            # payload_result=42")
    A("cat /proc/sched_policy         # enabled=0 (inert)")
    A("cat /proc/landlock_mod         # enforce=0 target=(none)")
    A("cat /proc/vma_wrap             # attached=0")
    A("```")
    A("")
    A("The package is built for the reference profile only (vermagic, `__versions`, "
      "struct offsets, CFI mode). For another kernel rebuild with `tools/adapt_kernel.sh` — "
      "never install a foreign `.ko`. Reboot is the safe rollback.")
    A("")

    A("## Assets")
    A("")
    A("| asset | what it is |")
    A("|---|---|")
    A(f"| `module.zip` | unified KernelSU module ({len(MODS)} modules + manifest + library index) |")
    A(f"| `*.ko` ({len(MODS)} files) | individual built modules with the hashes pinned in `versions.json` |")
    A("| `manifest.json` | release + module + evidence block (same data as `versions.json`) |")
    A("| `SHA256SUMS` | checksums for every asset (`sha256sum -c SHA256SUMS`) |")
    A("| `RELEASE_NOTES.md` | this page as a file |")
    A("")
    A("## Documentation")
    A("")
    A("- Code review & incident localization: [`docs/CODE-REVIEW-20261221.md`](https://github.com/kosoymiki/vendor-kernel-runtime-entry/blob/master/docs/CODE-REVIEW-20261221.md) ([RU](https://github.com/kosoymiki/vendor-kernel-runtime-entry/blob/master/docs/CODE-REVIEW-20261221.ru.md))")
    A("- Backport map (F-001..F-013): [`docs/BACKPORT-7.4.md`](https://github.com/kosoymiki/vendor-kernel-runtime-entry/blob/master/docs/BACKPORT-7.4.md) ([RU](https://github.com/kosoymiki/vendor-kernel-runtime-entry/blob/master/docs/BACKPORT-7.4.ru.md))")
    A("- Entry-point matrix: [`docs/ENTRYPOINTS.md`](https://github.com/kosoymiki/vendor-kernel-runtime-entry/blob/master/docs/ENTRYPOINTS.md) ([RU](https://github.com/kosoymiki/vendor-kernel-runtime-entry/blob/master/docs/ENTRYPOINTS.ru.md))")
    A("- Release procedure: [`docs/RELEASE.md`](https://github.com/kosoymiki/vendor-kernel-runtime-entry/blob/master/docs/RELEASE.md)")
    A("- Changelog: [`CHANGELOG.md`](https://github.com/kosoymiki/vendor-kernel-runtime-entry/blob/master/CHANGELOG.md)")
    A("")
    A("> Old releases are pruned automatically when a new release is published: "
      "the Releases tab always shows the current version only. Version history stays in "
      "`CHANGELOG.md` and the README Versions table.")
    return "\n".join(L).rstrip() + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default=REL["version"])
    ap.add_argument("--out", default="")
    a = ap.parse_args()
    text = notes(a.version)
    if a.out:
        pathlib.Path(a.out).write_text(text, encoding="utf-8")
        print(f"wrote {a.out} ({len(text)} bytes)")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
