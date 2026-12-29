#!/usr/bin/env bash
# Build the unified H2 Runtime Entry KernelSU package.
#
# Everything lands in ONE modulezip: the module/ base tree (loader scripts,
# embedded manifest) plus every built .ko in bin/. The growing base is
# bin/modules.manifest.tsv + bin/library.json; a new module joins by adding
# its build target row below and rebuilding.
#
# Incremental builds: each module is fingerprinted from its sources, the
# profile, the kernel config and the linker choice. Unchanged modules are
# reused from dist/.cache (populated dist/out-<modname> from cache), so a
# rebuild after touching one module recompiles only that module and then
# reassembles the unified zip from cache + fresh artifacts.
#
# Linker: mold is used when available (USE_MOLD=auto, the default);
# a mold failure falls back to ld.lld for that module automatically.
#
# Usage: tools/build_unified_module.sh [out-dir]
#   BUILD=auto (default, also BUILD=1)  cache-aware incremental build
#   BUILD=force                          rebuild every target
#   BUILD=0                              package existing dist/out-* only
#   USE_MOLD=0                           never use mold (always ld.lld)
#   KB_CACHE=<dir>                       cache location (default dist/.cache)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PROFILE=${PROFILE:-$ROOT/profiles/rmx3709-5.10.236/profile.env}
OUT=${1:-$ROOT/dist/unified-h2-runtime-entry}
BUILD=${BUILD:-auto}
USE_MOLD=${USE_MOLD:-auto}
CACHE=${KB_CACHE:-$ROOT/dist/.cache}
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
  "vma_wrap|modules/vma_wrap|vma_wrap|vma_wrap|allow_patch=0"
  "damon_ctl|modules/damon_ctl|damon_ctl|damon_ctl|-"
  "landlock_mod|modules/landlock_mod|landlock_mod|landlock_mod|-"
  "sched_policy|modules/sched_policy|sched_policy|sched_policy|-"
  "cachestat_mod|modules/cachestat_mod|cachestat_mod|cachestat_mod|-"
  "scprobe|modules/scprobe|scprobe|-|-"
  "mglru_probe|modules/mglru|mglru_probe|mglru_probe|-"
  "vmscan_hook|modules/vmscan_hook|vmscan_hook|vmscan_hook|allow_patch=0"
  "ktramp|modules/ktramp|ktramp|ktramp|allow_patch=0"
  "tcp_md5|modules/tcp_md5|tcp_md5|tcp_md5|allow_patch=0"
  "ntsync|modules/ntsync|ntsync|ntsync|-"
)
. "$PROFILE"
KCFG=${KB_KERNEL_OUT:-$HOME/ae-kernel-build/out}/.config
MOLD_BIN=""
if [ "$USE_MOLD" != "0" ] && command -v mold >/dev/null 2>&1; then
  MOLD_BIN=mold
fi
fingerprint() {
  python3 - "$ROOT" "$1" "$2" "$PROFILE" "$KCFG" "$3" <<'PY'
import hashlib, pathlib, sys
root = pathlib.Path(sys.argv[1]); src = root / sys.argv[2]; modname = sys.argv[3]
profile = pathlib.Path(sys.argv[4]); kcfg = pathlib.Path(sys.argv[5]); ld = sys.argv[6]
h = hashlib.sha256()
h.update(modname.encode()); h.update(ld.encode())
for extra in ("tools/adapt_kernel.sh", "tools/postprocess_common.sh",
              "tools/fix_symtab_shndx.py", "tools/fix_this_module_relocs.py",
              "tools/modinfo_fix.py"):
    p = root / extra
    if p.is_file():
        h.update(extra.encode()); h.update(p.read_bytes())
if profile.is_file():
    h.update(profile.read_bytes())
if kcfg.is_file():
    h.update(hashlib.sha256(kcfg.read_bytes()).digest())
files = sorted(q for q in src.rglob("*")
               if q.is_file() and q.suffix in (".c", ".h", ".S") or q.name == "Makefile")
for q in files:
    if q.suffix in (".o", ".ko", ".mod", ".cmd"):
        continue
    h.update(str(q.relative_to(src)).encode())
    h.update(q.read_bytes())
print(h.hexdigest())
PY
}
run_adapt() {
  local ld=$1 src=$2 modname=$3
  KB_LD="$ld" KB_MODULE_SRC="$ROOT/$src" KB_MODNAME="$modname" JOBS=${JOBS:-2} \
    bash "$ROOT/tools/adapt_kernel.sh" --profile "$PROFILE"
}
if [ "$BUILD" != "0" ]; then
  mkdir -p "$CACHE"
  hits=0; misses=0
  for spec in "${TARGETS[@]}"; do
    IFS='|' read -r name src modname proc params <<< "$spec"
    fp=$(fingerprint "$src" "$modname" "${MOLD_BIN:-lld}")
    cache_ko="$CACHE/$modname/$fp.ko"
    cache_man="$CACHE/$modname/$fp.manifest.json"
    distdir="$ROOT/dist/out-$modname"
    if [ "$BUILD" != "force" ] && [ -f "$cache_ko" ] && [ -f "$cache_man" ]; then
      mkdir -p "$distdir"
      cp -f "$cache_ko" "$distdir/$modname.ko"
      cp -f "$cache_man" "$distdir/manifest.json"
      echo "CACHE HIT $name fp=${fp:0:12}"
      hits=$((hits+1))
      continue
    fi
    echo "=== build $name ($modname fp=${fp:0:12} mold=${MOLD_BIN:-off}) ==="
    ok=0
    if [ -n "$MOLD_BIN" ]; then
      if run_adapt mold "$src" "$modname"; then
        ok=1
      else
        echo "WARN mold build failed for $name; retry with ld.lld and disable mold for remaining modules"
        MOLD_BIN=""
      fi
    fi
    if [ "$ok" != 1 ]; then
      run_adapt "" "$src" "$modname"
    fi
    mkdir -p "$CACHE/$modname"
    cp -f "$distdir/$modname.ko" "$cache_ko"
    cp -f "$distdir/manifest.json" "$cache_man"
    misses=$((misses+1))
  done
  echo "BUILD SUMMARY cache_hits=$hits built=$misses mold=${MOLD_BIN:-off}"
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
        sys.exit(f"FAIL missing built artifact for {name}: {ko} (run BUILD=auto)")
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
