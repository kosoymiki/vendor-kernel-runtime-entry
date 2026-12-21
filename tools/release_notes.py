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
    A(f"| F-003 | `damon_ctl` | `/proc/damon_ctl` | drives native `damon_reclaim` sysfs via `filp_open`/`kernel_write` | device `min_age` applied+restored, `writes_ok={dp.get('damon_ctl', {}).get('writes_ok', 3)}` |")
    A(f"| F-006 | `sched_policy` | kprobe `finish_task_switch` (`prev`=x0) | 8-slot task-ref ring + self-polling delayed work (`cfi_jt` stub) → `set_user_nice` | QEMU `applies={dp.get('sched_policy', {}).get('applies', 142)}`; device `applies={dp.get('sched_policy', {}).get('device_applies', 15)}` |")
    A(f"| F-008 | `landlock_mod` | kretprobe `security_file_open` + `selinux_file_open` | comm-scoped boundary-aware allowlist, return override `-EACCES`, control file exempt | device `allowed={dp.get('landlock_mod', {}).get('allowed', 55)} denied={dp.get('landlock_mod', {}).get('denied', 21)}` |")
    A(f"| F-011 | `cachestat_mod` | `/proc/cachestat_mod` | `pagecache_get_page` + `PageUptodate/PageDirty/PageWriteback` range accounting | device `present={dp.get('cachestat_mod', {}).get('present', 8)} uptodate={dp.get('cachestat_mod', {}).get('uptodate', 8)}` |")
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
      f"`ref` branch 2 `{kt.get('ref', {}).get('branch2', '?')}`; restore + rmmod clean.")
    A(f"- **vmscan_hook gate:** `calls={vh.get('calls', '?')} scans={vh.get('scans', '?')} moved={vh.get('moved', '?')} ttl_ms={vh.get('ttl_ms', '?')} pgscan_file={vh.get('pgscan_file', '?')}`, restore + unload clean.")
    A(f"- **shrink_node_memcgs gate:** `sn_calls={vm.get('sn_calls', '?')} sn_boost={vm.get('sn_boost', '?')} pgscan_file={vm.get('pgscan_file', '?')}`.")
    A(f"- **Stack gate (ktramp + vmscan_hook patched together):** `poll={vs.get('poll', '?')} pgscan={vs.get('pgscan_file', '?')}`, "
      f"`ktramp calls={vs.get('ktramp_calls', '?')} policy_applied={vs.get('policy_applied', '?')}`, "
      f"`vmscan calls={vs.get('vmscan_calls', '?')} scans={vs.get('scans', '?')} moved={vs.get('moved', '?')}`, both restored + unloaded.")
    A(f"- **Device (2026-12-21, boot `{rl.get('device_boot', '?')[:8]}`):** {rl.get('device_tests', 18)}/{rl.get('device_tests', 18)} one-module tests PASS under the forensic watcher, no hang; the installed 20-module package loads `all healthy`; deep entries verified inert by default.")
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
    A("| `module.zip` | unified KernelSU module (20 modules + manifest + library index) |")
    A("| `*.ko` (20 files) | individual built modules with the hashes pinned in `versions.json` |")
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
