#!/bin/bash

set -ex

pushd .
cd parse_trace
# ./target/release/parse_trace -m generate-inc ../linux_indcallnop_small_rohashmap/System.map ../ec/cfi_data.test.txt asdf
./target/release/parse_trace -m generate-inc ../linux_indcallnop_small_rohashmap/System.map ../ec/cfi_data_min.test.txt asdf
mv traces.inc ../ebpf/
popd

pushd .
cd ebpf
make policy
PATH=`realpath ../llvm-project_indcallnop/build/bin`:$PATH make LLVM=1 policy_kern.o
popd
