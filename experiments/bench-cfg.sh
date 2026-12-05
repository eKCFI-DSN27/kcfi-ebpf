#!/bin/bash
set -ex

# Benchmark counterpart of enforce-uname-trace.sh.
# No trace_pipe reader: this measures overhead, not violations.
# Override the results dir with RESULTS=.

usage() { echo "usage: $0 --source typm|kallgraph [run_bench.py args]" >&2; exit 1; }

SOURCE=
POLICY_CACHE=${POLICY_CACHE-off}
while [[ $# -gt 0 ]]; do
    case $1 in
        -source|--source) SOURCE="$2"; shift 2 ;;
        -h|--help) usage ;;
        *) break ;;
    esac
done

case "$POLICY_CACHE" in
    on|off) ;;
    *) echo "POLICY_CACHE must be off or on" >&2; exit 2 ;;
esac
# rm first: make keys off mtimes, which are not trustworthy across the 9p mount.
rm -f ../ebpf/policy_user ../ebpf/policy_kern.o
case "$SOURCE" in
    typm|kallgraph) cp ../ebpf/traces.inc.$SOURCE ../ebpf/traces.inc ;;
    *)              usage ;;
esac
make -C ../ebpf POLICY_CACHE="$POLICY_CACHE" policy_user policy_kern.o
results=${RESULTS:-results/cfg_$SOURCE}
python3 ../tools/policy_cache.py --mode "$POLICY_CACHE" \
    --results "$results" ../ebpf/policy_kern.o

insmod ../mod/ekcfi.ko
../ebpf/policy_user
../ekcfi_test/target/release/ekcfi_test -m trace -v vmlinux

set +x
python3 ../scripts/benchmarks/run_bench.py --output-dir "$results" "$@"
