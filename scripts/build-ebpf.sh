#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT/crates/infranerv-ebpf"

cargo +nightly build \
  --release \
  --target bpfel-unknown-none \
  -Z build-std=core \
  --target-dir "$REPO_ROOT/target"

OUT="$REPO_ROOT/target/bpfel-unknown-none/release/infranerv-ebpf"
STAMP="$OUT.src.sha256"
sha256sum \
  "$REPO_ROOT/crates/infranerv-ebpf/src/main.rs" \
  "$REPO_ROOT/crates/infranerv-ebpf-common/src/lib.rs" \
  "$REPO_ROOT/crates/infranerv-ebpf/Cargo.toml" \
  > "$STAMP"

echo "Built: $OUT"
echo "Stamp: $STAMP"
