#!/bin/bash
set -ex

# stdbuf: cat's buffer is otherwise lost when we SIGTERM it below.
stdbuf -o0 cat /sys/kernel/debug/tracing/trace_pipe > violations.txt &
PID=$!

insmod ../mod/ekcfi.ko
# The map is compiled in from fn_type.inc, so there is no data file argument.
../ebpf/policy_fn_type_user
../ekcfi_test/target/release/ekcfi_test -m trace -v vmlinux

set +x
for j in `seq 5`; do
    for i in `seq 100`; do uname -a >/dev/null; done
    sleep 1
done
set -x

kill $PID
wait $PID 2>/dev/null || true

cat violations.txt
