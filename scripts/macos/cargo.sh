#!/bin/bash
# Runs cargo on this tree the way macOS needs it: `scripts/macos/cargo.sh build --release ...`
#
# - applies the dependency patches (a no-op when they are applied already);
# - starts cargo outside the source tree, because the tree's .cargo/config.toml redirects
#   crates.io to Debian's packaged registry;
# - uses an empty environment with Apple's tools first. Inside a nix or devenv shell rustc
#   otherwise runs nix's cctools `strip` on what Apple's linker wrote, which damages it
#   ("mis-aligned LINKEDIT string pool") and shows up as
#   "can't find crate for <some procedural macro>";
# - takes cargo and rustc from PATH, or from nixpkgs when there are none;
# - tells a rustc from the nix store not to strip. nixpkgs builds it to strip with its own
#   llvm-strip, whatever PATH says, and that damages Apple's linker output the same way. The
#   client is then larger by the standard library's debug information.
# OpenSSL and zstd are built from source (the openssl crate's `vendored` feature, zstd-sys's
# bundled copy) and linked into the client, so it needs neither at run time. Everything is
# built for MACOSX_DEPLOYMENT_TARGET, macOS 15 unless set. OpenSSL's own folder is macOS's
# /etc/ssl, so the client finds the system's root certificates there (cert.pem) by itself.
# Output goes to native-target/.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
if ! command -v cargo >/dev/null || ! command -v rustc >/dev/null; then
    exec nix shell nixpkgs#cargo nixpkgs#rustc -c "$0" "$@"
fi
/usr/bin/python3 "$root/scripts/macos/apply-patches.py" >/dev/null
tools="$(dirname "$(command -v cargo)"):$(dirname "$(command -v rustc)")"
nostrip=""
case "$(realpath "$(command -v rustc)")" in /nix/store/*) nostrip=1 ;; esac
driver="$(mktemp -d)"
trap 'rm -rf "$driver"' EXIT
cd "$driver"
subcommand="$1"; shift
# Every command takes the tracked Cargo.lock as it is, except `update`, which writes it.
args=(--locked --manifest-path "$root/Cargo.toml" --target-dir "$root/native-target")
[ "$subcommand" != update ] || args=(--manifest-path "$root/Cargo.toml")
# What `proxmox-backup-client version` reports as repoid: the commit, marked when files differ from it.
repoid="$(git -C "$root" rev-parse HEAD)$(git -C "$root" diff --quiet --ignore-submodules HEAD || echo -dirty)"
env -i ${nostrip:+CARGO_PROFILE_RELEASE_STRIP=false} HOME="$HOME" REPOID="$repoid" PATH="$tools:/usr/bin:/bin:/usr/sbin:/sbin" SSL_CERT_FILE=/etc/ssl/cert.pem \
    MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-15.0}" OPENSSL_CONFIG_DIR=/etc/ssl \
    CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER=/usr/bin/clang CC=/usr/bin/clang AR=/usr/bin/ar \
    cargo "$subcommand" "${args[@]}" "$@"
