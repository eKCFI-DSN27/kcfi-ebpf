#!/bin/bash
set -ex

# Benchmark counterpart of the enforce-*.sh scripts, with no policy loaded.
# No trace_pipe reader: this measures overhead, not violations.
# Override the results dir with RESULTS=.

set +x
python3 ../scripts/benchmarks/run_bench.py --output-dir "${RESULTS:-results/baseline}" "$@"
