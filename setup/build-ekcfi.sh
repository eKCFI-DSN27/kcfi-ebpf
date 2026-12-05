#! /bin/bash
set -ex

# Build trace parsing tool

cd $EKCFI_WORKDIR/kcfi-ebpf/parse_trace
cargo build -r

# Build eBPF programs and loaders for different policies or for collecting
# the trace

cd $EKCFI_WORKDIR/kcfi-ebpf/ebpf
make

# Build the tool for runtime NOP patching

cd $EKCFI_WORKDIR/kcfi-ebpf/ekcfi_test
cargo build -r

# Build the eKCFI kernel module

cd $EKCFI_WORKDIR/kcfi-ebpf/mod
make LLVM=1
