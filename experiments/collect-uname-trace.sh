#!/bin/bash
set -ex

cat /sys/kernel/debug/tracing/trace_pipe > trace_data.txt &
PID=$!

insmod ../mod/ekcfi.ko
../ebpf/trace_user
../ekcfi_test/target/release/ekcfi_test -m trace -v vmlinux

set +x
for j in `seq 5`; do
    for i in `seq 100`; do uname -a >/dev/null; done
    sleep 1
done
set -x

kill $PID
wait $PID 2>/dev/null || true

sed -i '/uname/!d' trace_data.txt
tail -10 trace_data.txt
