#!/usr/bin/env bash
# Builds every fuzz target and runs all of them in parallel, one core each, for
# the given number of seconds (default: 24 h). Linux or WSL; needs nightly Rust,
# cargo-fuzz and a C++ compiler. Corpus, crashes and logs go to $FUZZ_WORK
# (default ~/spectra-fuzz), outside the repository.
set -euo pipefail

seconds="${1:-86400}"
here="$(cd "$(dirname "$0")" && pwd)"
work="${FUZZ_WORK:-$HOME/spectra-fuzz}"
mkdir -p "$work"
cd "$here"

targets="$(cargo +nightly fuzz list)"
# -O: optimized; -a: debug assertions and overflow checks on.
cargo +nightly fuzz build -O -a --target-dir "$work/target"
python3 seeds.py "$work/seeds"
bin="$work/target/x86_64-unknown-linux-gnu/release"

for target in $targets; do
  mkdir -p "$work/corpus/$target" "$work/artifacts/$target"
  case "$target" in
    prefetch | usn | appx) max_len=65536 ;;
    ruleset | jcs | server_messages | sse) max_len=32768 ;;
    *) max_len=4096 ;;
  esac
  "$bin/$target" "$work/corpus/$target" "$work/seeds/$target" \
    -artifact_prefix="$work/artifacts/$target/" \
    -max_total_time="$seconds" -timeout=10 -rss_limit_mb=2048 \
    -max_len="$max_len" -print_final_stats=1 \
    > "$work/$target.log" 2>&1 &
done

status=0
for job in $(jobs -p); do
  wait "$job" || status=1
done
for target in $targets; do
  printf '%-16s %s\n' "$target" "$(grep -E '^(Done|==[0-9]+== ERROR|SUMMARY)' "$work/$target.log" | tail -1)"
done
exit "$status"
