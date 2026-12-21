#!/usr/bin/env bash
# Build the unified H2 Runtime Entry KernelSU package.
#
# Everything lands in ONE modulezip: the module/ base tree (loader scripts,
# embedded manifest) plus every built .ko in bin/. The growing base is
# bin/modules.manifest.tsv + bin/library.json; a new module joins by adding
# its build target row below and rebuilding.
#
# Usage: BUILD=1 tools/build_unified_module.sh [out-dir]
#   BUILD=1  rebuild every target with tools/adapt_kernel.sh first
#   BUILD=0  (default) package the existing dist/out-<modname> artifacts
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PROFILE=${PROFILE:-$ROOT/profiles/rmx3709-5.10.236/profile.env}
OUT=${1:-$ROOT/dist/unified-h2-runtime-entry}
BUILD=${BUILD:-0}
# name|source-dir|modname|proc|params   (manifest order = load order)
TARGETS=(
  "kpaniclog|modules/kpaniclog|kpaniclog|kpaniclog|-"
  "kbootstrap|kernel|kbootstrap|kbootstrap|-"
  "kpatch|modules/kpatch|kpatch|kpatch|-"
  "vma_track|modules/vma_track|vma_track|vma_track|-"
  "alloc_tag|modules/alloc_tag|alloc_tag|alloc_tag|-"
  "memcg_track|modules/memcg_track|memcg_track|memcg_track|-"
  "sched_track|modules/sched_track|sched_track|sched_track|-"
  "lsm_track|modules/lsm_track|lsm_track|lsm_track|-"
  "tcp_track|modules/tcp_track|tcp_track|tcp_track|-"
  "iouring_track|modules/iouring_track|iouring_track|iouring_track|-"
  "syscall_track|modules/syscall_track|syscall_track|syscall_track|-"
  "scprobe|modules/scprobe|scprobe|-|-"
  "mglru_probe|modules/mglru|mglru_probe|mglru_probe|-"
  "vmscan_hook|modules/vmscan_hook|vmscan_hook|vmscan_hook|allow_patch=0"
  "ktramp|modules/ktramp|ktramp|ktramp|allow_patch=0"
)
if [ "$BUILD" = 1 ]; then
  for spec in "${TARGETS[@]}"; do
    IFS='|' read -r name src modname proc params <<< "$spec"
    echo "=== build $name ($modname) ==="
    KB_MODULE_SRC="$ROOT/$src" KB_MODNAME="$modname" JOBS=${JOBS:-2} \
      bash "$ROOT/tools/adapt_kernel.sh" --profile "$PROFILE"
  done
fi
mkdir -p "$OUT/module/bin" "$OUT/module/tools"
cp -a "$ROOT/module/." "$OUT/module/"
printf '%s\n' "${TARGETS[@]}" > "$OUT/.targets.txt"
rm -f "$OUT/module/bin"/*.ko "$OUT/module/bin/modules.manifest.tsv" "$OUT/module/bin/library.json"
cp -f "$ROOT/tools/kpaniclog_setup.py" "$ROOT/tools/kpaniclog_read.py" \
      "$ROOT/tools/kpaniclog-arm.sh" "$ROOT/tools/kpaniclog-read-boot.sh" \
      "$OUT/module/tools/"
python3 - "$ROOT" "$OUT" "$PROFILE" <<'PY'
import datetime, hashlib, json, pathlib, shutil, sys
root, out, profile = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), sys.argv[3]
specs = [ln.strip() for ln in (out / ".targets.txt").read_text().splitlines() if ln.strip()]
rows, mods = [], []
vermagic = None
for spec in specs:
    name, src, modname, proc, params = spec.split("|")
    dist = root / "dist" / f"out-{modname}"
    ko = dist / f"{modname}.ko"
    man = dist / "manifest.json"
    if not ko.is_file() or not man.is_file():
        sys.exit(f"FAIL missing built artifact for {name}: {ko} (run BUILD=1)")
    m = json.loads(man.read_text())
    sha = hashlib.sha256(ko.read_bytes()).hexdigest()
    if m.get("sha256") and m["sha256"] != sha:
        sys.exit(f"FAIL {name}: dist manifest sha {m['sha256']} != computed {sha}")
    vermagic = vermagic or m.get("vermagic", "")
    dest = out / "module" / "bin" / f"{modname}.ko"
    shutil.copy2(ko, dest)
    rows.append((name, f"{modname}.ko", sha, proc, params))
    mods.append({"name": name, "file": f"{modname}.ko", "sha256": sha,
                 "proc": proc, "params": params, "source": src,
                 "dist_manifest": str(man.relative_to(root))})
tsv = out / "module" / "bin" / "modules.manifest.tsv"
tsv.write_text("name\tfile\tsha256\tproc\tparams\n" + "".join(
    "\t".join(r) + "\n" for r in rows))
library = {
    "id": "h2-runtime-entry",
    "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "profile": profile,
    "vermagic": vermagic,
    "growth": "Add a target row in tools/build_unified_module.sh; the .ko and this manifest are regenerated into the same unified module.",
    "modules": mods,
}
(out / "module" / "bin" / "library.json").write_text(json.dumps(library, indent=2) + "\n")
pkg = (root / "module" / "module.prop").read_text()
meta = {}
for ln in pkg.splitlines():
    if "=" in ln:
        k, v = ln.split("=", 1)
        meta[k.strip()] = v.strip()
(out / "manifest.json").write_text(json.dumps({
    "id": meta.get("id", "h2-runtime-entry"),
    "name": meta.get("name", ""),
    "version": meta.get("version", ""),
    "versionCode": meta.get("versionCode", ""),
    "profile": profile,
    "vermagic": vermagic,
    "modules": mods,
    "artifact": "module.zip",
}, indent=2) + "\n")
print(f"embedded {len(mods)} modules")
PY
rm -f "$OUT/.targets.txt" "$OUT/module.zip"
( cd "$OUT/module" && zip -qr ../module.zip . -x '*.log' -x '.panic_on_oops.orig' )
( cd "$OUT" && sha256sum module.zip module/bin/*.ko manifest.json module/bin/modules.manifest.tsv module/bin/library.json > SHA256SUMS )
echo "PASS unified module: $OUT/module.zip"
sha256sum "$OUT/module.zip"
ls -l "$OUT/module.zip" "$OUT/module/bin"
