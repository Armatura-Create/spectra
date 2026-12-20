#!/bin/sh
# Regenerates THIRD_PARTY_LICENSES.md (D46). Needs `npm --prefix ui ci` and
# cargo-about 0.9 (`cargo install --locked cargo-about --version 0.9.3 --features cli`).
# With --check it fails when the file in the repository is not current.
set -eu
cd "$(dirname "$0")/.."
out=$(mktemp)
trap 'rm -f "$out" "$out.rust"' EXIT
cargo about generate --locked --fail -m crates/spectra-app/Cargo.toml licenses/rust.hbs -o "$out.rust"
{
  cat licenses/header.md
  node licenses/npm.mjs
  printf '\n## Rust crates\n\nCrates linked into the exe (Windows target, without build and dev dependencies):\n'
  cat "$out.rust"
} | tr -d '\r' > "$out" # some license texts use CRLF; the repository stores LF
if [ "${1:-}" = "--check" ]; then
  if ! diff -u THIRD_PARTY_LICENSES.md "$out"; then
    echo "THIRD_PARTY_LICENSES.md is not current: run licenses/generate.sh" >&2
    exit 1
  fi
  echo "THIRD_PARTY_LICENSES.md is current"
else
  cp "$out" THIRD_PARTY_LICENSES.md
fi
