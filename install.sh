#!/bin/sh
set -eu

prefix="${PREFIX:-/usr/local}"
bindir="$prefix/bin"
root="$(cd "$(dirname "$0")" && pwd)"

if ! command -v cargo > /dev/null 2>&1; then
  echo "cargo was not found. Install Rust from https://rustup.rs and try again." >&2
  exit 1
fi

cargo build --release --locked -p findjector --manifest-path "$root/Cargo.toml"
target_dir="$(cargo metadata --format-version 1 --no-deps --manifest-path "$root/Cargo.toml" | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
binary="${target_dir:-$root/target}/release/findjector"
if [ ! -x "$binary" ]; then
  echo "Build finished but $binary was not found." >&2
  exit 1
fi

if mkdir -p "$bindir" 2> /dev/null && [ -w "$bindir" ]; then
  install -m 0755 "$binary" "$bindir/findjector"
else
  echo "Installing to $bindir requires administrator rights."
  sudo install -d -m 0755 "$bindir"
  sudo install -m 0755 "$binary" "$bindir/findjector"
fi

echo "Installed $("$bindir/findjector" --version) to $bindir/findjector"
echo "Run 'findjector update' once to download the intel cache."
