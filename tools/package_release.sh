#!/usr/bin/env bash
# Build dist/release-v<version>/ from versions.json, the built artifacts and the
# unified growing module.
#
# Steps (docs/RELEASE.md, steps 10-12):
#   1. verify every module .ko in versions.json against its built artifact hash
#      (never copy a stale one);
#   2. copy every .ko into the release directory;
#   3. copy the current module/module.prop into every dist/out-*/module/ tree;
#   4. package the unified growing module (20 modules in one KernelSU module.zip)
#      with BUILD=0 (no recompile; the per-module build gates already ran);
#   5. write manifest.json (release + modules + evidence) and SHA256SUMS.
#
# Usage: tools/package_release.sh [version]
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
cd "$HERE"

VER=${1:-$(python3 -c 'import json;print(json.load(open("versions.json"))["release"]["version"])')}
OUT="dist/release-v$VER"
PROFILE=${PROFILE:-rmx3709-5.10.236}

if [ -d "$OUT" ]; then
  echo "FAIL $OUT already exists (move it to dist/attic-<date>/ first)"
  exit 1
fi

# 1-2. verify + stage every module artifact
python3 - "$VER" "$OUT" "$PROFILE" <<'PY'
import hashlib, json, pathlib, shutil, sys
ver, out, profile = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3]
d = json.load(open("versions.json"))
assert d["release"]["version"] == ver, f"versions.json release {d['release']['version']} != {ver}"
out.mkdir(parents=True, exist_ok=True)
mods = []
for m in d["modules"]:
    name = m["name"]
    p = pathlib.Path("dist") / f"out-{name}" / f"{name}.ko"
    assert p.is_file(), f"{name}: built artifact missing at {p} (run tools/build_unified_module.sh)"
    got = hashlib.sha256(p.read_bytes()).hexdigest()
    assert got == m["sha256"], f"{name}: built {got} != versions.json {m['sha256']}"
    shutil.copy2(p, out / p.name)
    mods.append({k: m[k] for k in ("name", "version", "sha256", "status", "gate") if k in m})
manifest = {
  "release": d["release"],
  "profile": profile,
  "modules": mods,
  "evidence": d["evidence"],
}
(out / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n")
print(f"staged {len(mods)} modules + manifest.json")
PY

# 3. package metadata must match the release block everywhere it is shipped
for dir in dist/out-*/module; do
  [ -d "$dir" ] || mkdir -p "$dir"
  cp -f module/module.prop "$dir/module.prop"
done

# 4. unified growing module (all modules + manifest + library inside one module.zip)
BUILD=0 bash tools/build_unified_module.sh "$HERE/dist/unified-h2-runtime-entry"
cp -f dist/unified-h2-runtime-entry/module.zip "$OUT/module.zip"

# 5. checksums
( cd "$OUT" && sha256sum *.ko module.zip manifest.json > SHA256SUMS )

echo "PASS release $VER staged in $OUT"
ls -l "$OUT" | head -30
