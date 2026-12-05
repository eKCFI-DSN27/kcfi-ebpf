#!/bin/bash
set -ex

cat /sys/kernel/debug/tracing/trace_pipe > violations.txt &
PID=$!

insmod ../mod/ekcfi.ko
../ebpf/policy_fentry_user ../ebpf/fn_entries.txt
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
