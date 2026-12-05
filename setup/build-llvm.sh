#!/bin/bash
set -ex

cd $EKCFI_WORKDIR/kcfi-ebpf
mkdir -p llvm-project/build && cd llvm-project/build
cmake -GNinja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_COMPILER=gcc \
    -DCMAKE_CXX_COMPILER=g++ \
    -DLLVM_ENABLE_PROJECTS="clang;lld" \
    -DLLVM_TARGETS_TO_BUILD="X86;BPF" \
    -DLLVM_ENABLE_ASSERTIONS=ON \
    -DCMAKE_C_FLAGS=-pipe \
    -DCMAKE_CXX_FLAGS=-pipe \
    -DLLVM_PARALLEL_LINK_JOBS="2" \
    ../llvm

/usr/bin/time -v ninja -j$(nproc)
