# Release procedure (and why it is mechanical)

A version bump in this repository is not one edit. The release number, every
module hash and every measured counter appear in:

- `module/module.prop` (package metadata),
- `README.md` and `README.ru.md` (version history table, module table, evidence
  table),
- `docs/ENTRYPOINTS.md` / `.ru.md` (mechanism evidence),
- `docs/MGLRU.md` / `.ru.md` (probe counters),
- `docs/VMSSCAN-HOOK.md` / `.ru.md` (hook mechanism and counters),
- each `modules/<name>/README.md` (artifact hash and measured numbers),
- **eleven generated SVGs** — the banner carries the release chip, the advantages
  and pipeline panels restate the guarantees, the library cards carry per-module
  versions for every module in `versions.json`, the package and hook panels
  restate the install and reclaim paths, the evidence card carries the measured
  counters, and `deep-modules.svg` carries the five deep 7.4 entry points.

Missing one of those produces documentation that lies about a binary. That has
already happened here: the banner chip said `v1.0.3` while `module.prop` still
said `1.0.2`, and the library card versions were hardcoded in the generator.
Both are now impossible by construction.

## Single source of truth

[`versions.json`](../versions.json) holds the release block, the module list
(name, version, status, sha256, gate, directory) and the measured evidence
block. `tools/make_assets.py` reads it; `tools/check_versions.py` enforces it.

```json
{
  "release": { "version": "2.1.0", "versionCode": 17, "date": "2026-12-21" },
  "modules": [
    { "name": "vmscan_hook", "version": "1.5.1", "status": "experimental",
      "sha256": "255771ed0649e06e67e9921735aa4762815074456ec8e6bc25344235a7063fe3",
      "gate": "tests/qemu_vmscan_hook_gate.sh",
      "dir": "modules/vmscan_hook" }
  ],
  "evidence": { "vmscan_hook": { "calls": 89, "scans": 18903, "moved": 9374640 } }
}
```

Counters in `evidence` are copied from the gate log of the artifact whose
`sha256` sits in the same file. Rebuild without a fresh log means the counters
are not evidence and must not be pasted.

## Checklist

Run it top to bottom; nothing here is optional.

1. **Build and gate the modules.** A bump without fresh gate logs is not a
   release: every module passes a probe gate (`tests/qemu_probe_gate.sh`), the
   4-vCPU SMP stress gate (`tests/qemu_smp_stress_gate.sh`), and the static
   hook-safety linter (`node tools/audit_hook_safety.mjs` must print
   `violations=0`). New or changed deep modules also pass their one-module device
   test (`tests/device_deep_test.sh`). Build twice when the artifact is pinned by
   hash; both builds must produce the same byte string.
2. **`versions.json`** — release version/versionCode/date, module `version`,
   `sha256`, `status`, and the `evidence` counters from the fresh log.
3. **`module/module.prop`** — same `version` and `versionCode`.
4. **`README.md` and `README.ru.md`** — add the version row to *Versions*, update
   the module table, the evidence table, and the roadmap if a stage moved.
   Both languages, in the same commit.
5. **`docs/ENTRYPOINTS.md` / `.ru.md`** — new mechanism row or new evidence.
6. **`docs/MGLRU.md` / `.ru.md`** — counters and stage status, if they moved.
7. **`docs/VMSSCAN-HOOK.md` / `.ru.md`** — hook counters, `moved`/`ttl_ms`, and
   the stack-gate numbers.
8. **`modules/<name>/README.md`** — hash, counters, limits.
9. **Regenerate the graphics:** `python3 tools/make_assets.py`. Never edit an
   SVG by hand; the gate re-renders all eleven from `versions.json` and compares
   the bytes.
10. **Gate:** `python3 tools/check_versions.py && bash tests/static_checks.sh`.
11. **Package the release:** `tools/package_release.sh [version]` — it verifies
    every module's built `.ko` against `versions.json` (a stale artifact is a hard
    fail), copies every `.ko`, refreshes every `dist/out-*/module/module.prop`,
    packages the unified growing module with `BUILD=0 tools/build_unified_module.sh`
    (all 21 modules + `modules.manifest.tsv` + `library.json` in one KernelSU
    `module.zip`), and writes `module.zip`, `manifest.json` and `SHA256SUMS` into
    `dist/release-v<ver>/`. Run it from a clean `dist/`: an existing release
    directory must be moved to `dist/attic-<date>/` first.
12. **Verify** the release directory against `versions.json` (`sha256sum -c
    dist/release-v<ver>/SHA256SUMS`) and the packaged `module.prop`.
13. **Commit, tag, release** (`gh release create …`), then verify **CI success
    and a fresh clone passing the static gate**.

## What the gate actually checks

`tools/check_versions.py` fails when:

1. `module.prop` disagrees with `versions.json` (version or versionCode);
2. a module `sha256` is missing from either root README;
3. the current release version is not mentioned in either root README;
4. a module has no directory, `README.md` or `Makefile`;
5. a `docs/*.ru.md` has no English counterpart, or a paired document is missing;
6. regenerating the eleven SVGs from `versions.json` does not reproduce the files
   byte-for-byte (i.e. someone hand-edited a graphic);
7. a stale artifact hash appears in a current-state document — every 64-hex
   string and every shortened hash followed by `…` must belong to a module in
   `versions.json`. Timestamped stage records (`docs/BACKPORT-7.4.*`,
   `docs/MGLRU-STAGE-*`) are excluded by name on purpose: they record what was
   measured on that date, and rewriting them would falsify the record;
8. either root README's module table row does not show the current version;
9. a module README does not carry its current artifact hash;
10. a copied `module.prop` under `dist/out-*/module/` disagrees with the release
    block (that copy is what ends up inside `module.zip`).

`tests/static_checks.sh` additionally fails when any README loses its
active-development notice, and runs the asset consistency check itself.

## Reflection: why a human checklist is not enough

- **The failure is silent.** A stale hash still renders; a stale banner still
  looks right. Only a diff against the source of truth catches it.
- **Two languages drift independently.** The Russian README is the one that
  rots when a bump is done at 2 a.m. after an English edit.
- **Graphics are data.** The banner, library cards and evidence card are
  *rendered facts*, not decoration. Treating them as art is exactly how they end
  up contradicting the tables below them.
- **Counters are evidence only next to their artifact.** A number from an older
  `.ko` pasted under a newer hash is the same lie as a stale hash, so the
  numbers move together with the pin, never separately.
- **The package is part of the surface.** `dist/out-*/module/module.prop` is the
  file users install; leaving an old one there ships the previous release under
  the new tag.
- **CI must be able to fail.** A check that only exists in a document is a
  suggestion. `check_versions.py` runs in `static_checks.sh`, which runs in CI on
  every push and pull request.


## Unified growing module (2026-12-21)

`tools/build_unified_module.sh` builds each module from its source with the CFI/ABI
adaptation and a fingerprint cache (`dist/.cache/<module>/<fp>.ko`), then embeds all
modules plus `bin/modules.manifest.tsv` and `bin/library.json` into one KernelSU
package (`dist/unified-h2-runtime-entry/module.zip`). A new module joins by adding a
row to `TARGETS` in the builder, a README, a `versions.json` entry and the README
tables. The runtime loader (`module/runtime-loader.sh`) loads the manifest in order,
arms `kpaniclog` first (`panic_on_oops=0` backup) and polls health up to 2 s per
module instead of a fixed sleep.

Module tiers in 2.1.1 (21 modules): CFI/payload base (`kbootstrap`), probes
(`kpatch`, `scprobe`), experimental policy probes (`ktramp`, `vmscan_hook`,
`mglru_probe`), 8 observability trackers (`vma_track`, `alloc_tag`, `memcg_track`,
`sched_track`, `lsm_track`, `tcp_track`, `iouring_track`, `syscall_track`), 6 deep
7.4 entry points (`vma_wrap`, `damon_ctl`, `landlock_mod`, `sched_policy`,
`cachestat_mod`, `tcp_md5`) and `kpaniclog` (panic capture, armed first).

Gates that guard the package beyond `check_versions.py` + `static_checks.sh`:

- `node tools/audit_hook_safety.mjs` — static hook-safety lint (atomic-context APIs,
  post_handler return override, raw page flags, SMP text-patch guard, d_path fs
  guard, shared read buffers, ABI register);
- `tests/run_qemu_gates.sh` — probe + 4 vCPU SMP stress gates for every module;
- `tests/device_deep_test.sh` — one-module device tests with synced breadcrumbs.
