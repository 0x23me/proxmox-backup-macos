#!/bin/bash
# Brings an upstream release into this repository: `scripts/macos/import-upstream.sh v4.2.15`
#
# The branch `main` holds upstream's releases as snapshots: one commit per release with exactly
# the files of upstream's tag, and none of upstream's history, which has a file larger than
# GitHub accepts. This script adds the snapshot of the tag given to `main` and merges `main`
# into the branch checked out, so Git sees what upstream changed between the two releases and
# what this repository changed, and reports only where both touched the same lines.
#
# After the merge, see "Following upstream" in README.macos.md for what is left to do.
set -euo pipefail
tag="${1:?usage: $0 <upstream tag, for example v4.2.15>}"
url=https://git.proxmox.com/git/proxmox-backup.git
cd "$(git rev-parse --show-toplevel)"

[ "$(git branch --show-current)" != main ] || { echo "check out the branch to merge into, not main" >&2; exit 1; }
git diff --quiet --ignore-submodules HEAD || { echo "commit or stash your changes first" >&2; exit 1; }
previous="$(git rev-parse --verify --quiet refs/heads/main)" || {
    echo "there is no local branch main; make it from the remote's: git branch main <remote>/main" >&2; exit 1; }
git merge-base --is-ancestor "$previous" HEAD || {
    echo "main has a snapshot this branch has not merged yet; merge main first" >&2; exit 1; }

git fetch --no-tags "$url" "refs/tags/$tag"
commit="$(git rev-parse 'FETCH_HEAD^{commit}')"
tree="$(git rev-parse 'FETCH_HEAD^{tree}')"
[ "$tree" != "$(git rev-parse "$previous^{tree}")" ] || { echo "main is at $tag already" >&2; exit 1; }

snapshot="$(git commit-tree "$tree" -p "$previous" -m "Import exact PBS $tag source snapshot

The tree of upstream's tag $tag, commit
$commit of
$url, with nothing changed.
Upstream's history stays out of this repository: it holds a file larger
than GitHub accepts.")"
git update-ref refs/heads/main "$snapshot" "$previous"
echo "main is now the snapshot of $tag ($snapshot)"
git merge --no-ff --no-commit main || true
echo
echo "The merge is not committed. Resolve what conflicts, then go through README.macos.md,"
echo "\"Following upstream\", and commit with: git commit -m \"Merge PBS $tag\""
