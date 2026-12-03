#!/usr/bin/env python3
"""Says whether vendor/proxmox has the crate versions Cargo.toml asks for.

  check-vendor-versions.py            the commit checked out in vendor/proxmox
  check-vendor-versions.py <commit>   another commit of vendor/proxmox, to find one that fits

Exit status 0 when every Proxmox crate named in [workspace.dependencies] is there in a
version that satisfies its requirement.
"""
from pathlib import Path
import re
import subprocess
import sys

root = Path(__file__).resolve().parents[2]
commit = sys.argv[1] if len(sys.argv) > 1 else "HEAD"


def show(path):
    result = subprocess.run(["git", "-C", str(root / "vendor/proxmox"), "show", f"{commit}:{path}"],
                            capture_output=True, text=True)
    return result.stdout if result.returncode == 0 else None


def satisfies(have, need):
    """Cargo's default (caret) requirement: same leading non-zero part, and not older."""
    have = [int(part) for part in re.split(r"[.+-]", have)[:3]]
    need = [int(part) for part in need.split(".")]
    fixed = 1 if need[0] > 0 else 2
    return have[:fixed] == need[:fixed] and have >= (need + [0, 0])[:3]


def section(text, name):
    """The lines of one [section] of a manifest."""
    found = re.search(r"^\[" + re.escape(name) + r"\]\n(.*?)(?=^\[|\Z)", text, re.M | re.S)
    return found.group(1) if found else ""


wanted = {}
for line in section((root / "Cargo.toml").read_text(), "workspace.dependencies").splitlines():
    found = re.match(r'([\w-]+)\s*=\s*(?:"([^"]+)"|\{.*?\bversion\s*=\s*"([^"]+)")', line)
    if found:
        wanted[found.group(1)] = found.group(2) or found.group(3)
problems = 0
for name, need in sorted(wanted.items()):
    if not (name.startswith("proxmox-") or name in ("pbs-api-types", "pve-api-types")) or name == "proxmox-fuse":
        continue
    manifest = show(f"{name}/Cargo.toml")
    if manifest is None:
        print(f"missing  {name} (need {need})")
        problems += 1
        continue
    have = re.search(r'^version\s*=\s*"([^"]+)"', section(manifest, "package"), re.M)
    if have is None:
        print(f"unknown  {name}: no version in its manifest (need {need})")
        problems += 1
        continue
    have = have.group(1)
    if not satisfies(have, need):
        print(f"too old  {name}: need {need}, have {have}")
        problems += 1
print(f"vendor/proxmox at {commit}: " + ("fits" if problems == 0 else f"{problems} crates do not fit"))
sys.exit(1 if problems else 0)
