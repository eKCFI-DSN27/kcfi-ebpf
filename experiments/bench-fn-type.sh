#!/bin/bash
set -ex

# Benchmark counterpart of enforce-fn-type.sh.
# No trace_pipe reader: this measures overhead, not violations.
# Override the results dir with RESULTS=.
insmod ../mod/ekcfi.ko
../ebpf/policy_fn_type_user
../ekcfi_test/target/release/ekcfi_test -m trace -v vmlinux

set +x
python3 ../scripts/benchmarks/run_bench.py --output-dir "${RESULTS:-results/fn-type}" "$@"
