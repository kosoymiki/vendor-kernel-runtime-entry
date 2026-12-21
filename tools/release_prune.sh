#!/usr/bin/env bash
# release_prune.sh — keep the Releases tab clean: only the newest N releases stay
# published, every older release (and its assets) is removed from GitHub.
#
# Git tags are intentionally KEPT (they are cheap history and let anyone check
# out an old tree); only the GitHub release objects and their assets are pruned.
# The version history stays readable in CHANGELOG.md and the README Versions table.
#
# Usage: tools/release_prune.sh [--apply] [--keep N]
#   default is a dry run: prints what would be deleted, exits 0.
#   --apply        delete the older releases (requires gh auth or GH_TOKEN)
#   --keep N       number of newest releases to keep (default 1)
#   --local        also move older dist/release-v* directories into dist/attic-<date>/
#   --local-only   only do the local cleanup
#
# The GitHub Actions workflow .github/workflows/release.yml runs
# `--apply --keep 1` automatically whenever a release is published.
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
cd "$HERE"
APPLY=0; KEEP=${KEEP:-1}; LOCAL=0; LOCAL_ONLY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) APPLY=1 ;;
    --keep) shift; KEEP=${1:-1} ;;
    --local) LOCAL=1 ;;
    --local-only) LOCAL=1; LOCAL_ONLY=1 ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
  shift
done
GH=${GH:-gh}
CUR=$(python3 -c 'import json;print(json.load(open("versions.json"))["release"]["version"])')

local_prune() {
  local attic="dist/attic-$(date +%Y%m%d-%H%M%S)"
  local moved=0
  for d in dist/release-v*; do
    [ -d "$d" ] || continue
    local v=${d#dist/release-v}
    [ "$v" = "$CUR" ] && continue
    moved=$((moved+1))
    if [ "$APPLY" = 1 ]; then
      mkdir -p "$attic"; mv "$d" "$attic/"
      echo "local: moved $d -> $attic/"
    else
      echo "local: would move $d -> $attic/ (dry-run)"
    fi
  done
  echo "local release dirs: kept dist/release-v$CUR, older=$moved"
}

if [ "$LOCAL_ONLY" = 0 ]; then
  # newest first, using the release publication timestamp
  mapfile -t rows < <("$GH" release list --limit 100 --json tagName,publishedAt,isLatest \
      --jq 'sort_by(.publishedAt) | reverse | .[] | [.tagName, .publishedAt, (.isLatest|tostring)] | @tsv')
  total=${#rows[@]}
  echo "github releases: total=$total keep=$KEEP current=v$CUR"
  kept=0
  for row in "${rows[@]}"; do
    IFS=$'\t' read -r tag pub latest <<< "$row"
    if [ "$kept" -lt "$KEEP" ] || [ "$tag" = "v$CUR" ]; then
      kept=$((kept+1))
      echo "keep   $tag ($pub)"
      continue
    fi
    if [ "$APPLY" = 1 ]; then
      "$GH" release delete "$tag" --yes
      echo "deleted $tag"
    else
      echo "would delete $tag ($pub)  [dry-run; pass --apply]"
    fi
  done
fi

[ "$LOCAL" = 1 ] && local_prune
echo "PASS release_prune done (apply=$APPLY keep=$KEEP)"
