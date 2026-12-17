#!/usr/bin/env bash
# Use a fresh directory per build and a separate LLVM profile per passing case.
set -euo pipefail
cd "$(dirname "$0")/../.."
probe_toolchain=${1:-nightly}
probe_out=$(mktemp -d "${2:-/tmp}/tdns-mcdc.XXXXXX")
probe_host=$(rustc "+$probe_toolchain" -vV | sed -n 's/^host: //p')
probe_llvm="$(rustc "+$probe_toolchain" --print sysroot)/lib/rustlib/$probe_host/bin"
test -x "$probe_llvm/llvm-cov"
test -x "$probe_llvm/llvm-profdata"
rustc "+$probe_toolchain" -vV > "$probe_out/toolchain.txt"
rustc "+$probe_toolchain" --edition=2024 -C opt-level=0 -C instrument-coverage -Z coverage-options=condition \
  tools/decision-coverage/probe.rs -o "$probe_out/probe"
sha256sum tools/decision-coverage/probe.rs "$probe_out/probe" > "$probe_out/sha256.txt"
while read -r decision a b c expected _hand_path; do
  case_id="$decision-$a$b$c"
  observed=$(LLVM_PROFILE_FILE="$probe_out/$case_id.profraw" "$probe_out/probe" "$decision" "$a" "$b" "$c")
  test "$observed" = "$expected"
  printf '%s\t%s\t%s\n' "$case_id" "$expected" "$observed" >> "$probe_out/outcomes.tsv"
  "$probe_llvm/llvm-profdata" merge "$probe_out/$case_id.profraw" -o "$probe_out/$case_id.profdata"
  "$probe_llvm/llvm-cov" export "$probe_out/probe" -instr-profile="$probe_out/$case_id.profdata" > "$probe_out/$case_id.json"
  "$probe_llvm/llvm-cov" show "$probe_out/probe" -instr-profile="$probe_out/$case_id.profdata" \
    -show-mcdc tools/decision-coverage/probe.rs > "$probe_out/$case_id.txt"
done < tools/decision-coverage/cases.tsv
python3 tools/decision-coverage/inspect_report.py "$probe_out"
printf '%s\n' "$probe_out"
