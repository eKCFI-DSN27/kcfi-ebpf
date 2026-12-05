#!/bin/bash
set -ex

# Benchmark counterpart of enforce-fn-entry.sh.
# No trace_pipe reader: this measures overhead, not violations.
# Override the results dir with RESULTS=.
insmod ../mod/ekcfi.ko
../ebpf/policy_fentry_user ../ebpf/fn_entries.txt
../ekcfi_test/target/release/ekcfi_test -m trace -v vmlinux

set +x
python3 ../scripts/benchmarks/run_bench.py --output-dir "${RESULTS:-results/fn-entry}" "$@"
