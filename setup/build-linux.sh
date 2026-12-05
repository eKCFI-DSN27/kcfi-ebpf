#!/bin/bash
set -ex

# FIXME how to get the in-tree .config from defconfig?
cd $EKCFI_WORKDIR/kcfi-ebpf/linux

# EKCFI_CONFIG: a complete .config to build instead of the in-tree base, e.g.
# the per-node config the Ansible kconfig role generates (Ubuntu's drivers for
# this node built in, eKCFI settings for everything else).
cp "${EKCFI_CONFIG:-config-6.3.6-ekcfi}" .config

make LLVM=1 oldconfig
# LTO {{
./scripts/config -e LTO
./scripts/config -e LTO_CLANG
./scripts/config -e LTO_CLANG_THIN
make LLVM=1 oldconfig
# }} // LTO

# 5min
/usr/bin/time -v make LLVM=1 -j`nproc`

make LLVM=1 -j`nproc` tools/bpf/bpftool

# Sanity check: should be regular ELF (without LTO) or LLVM bitcode (with LTO)
file kernel/sched/core.o

exit 0

# I attempted to separate kernel source directory and (potentially multiple)
# build directories but it caused more trouble than benefits, such as weird
# pathnames encoded in debug info that need script accommodation here and
# there. What finally beat me is some source files seem generated at build
# time so that static analyzers have to fetch source code in both source
# directory and build directory. I give up for now.
deprecated() {
    # FIXME how to get the in-tree .config from defconfig?
    cd $EKCFI_WORKDIR/kcfi-ebpf/linux

    rm -rf ../linux-lto-none
    mkdir ../linux-lto-none
    cp config ../linux-lto-none/.config
    make LLVM=1 oldconfig O=../linux-lto-none
    make LLVM=1 -j`nproc` O=../linux-lto-none
    make LLVM=1 -j`nproc` O=../linux-lto-none tools/bpf/bpftool
    cp -r {.,../linux-lto-none}/tools/bpf/bpftool/bash-completion

    # According to AI, without "-fdebug-prefix-map=" the build happens
    # under object root directory and sees ../linux/kernel/sched/fair.c
    # and for mysterious reason ../ is normalized out. It causes trouble
    # for static analysis that heavily assumes pathname.
    rm -rf ../linux-lto-clang-thin
    mkdir ../linux-lto-clang-thin
    cp config ../linux-lto-clang-thin/.config
    make LLVM=1 KCFLAGS="-fdebug-prefix-map=$(realpath .)/=" oldconfig O=../linux-lto-clang-thin
    # LTO {{
    ./scripts/config --file ../linux-lto-clang-thin/.config -e LTO
    ./scripts/config --file ../linux-lto-clang-thin/.config -e LTO_CLANG
    ./scripts/config --file ../linux-lto-clang-thin/.config -e LTO_CLANG_THIN
    make LLVM=1 KCFLAGS="-fdebug-prefix-map=$(realpath .)/=" oldconfig O=../linux-lto-clang-thin
    # }} // LTO
    make LLVM=1 KCFLAGS="-fdebug-prefix-map=$(realpath .)/=" -j`nproc` O=../linux-lto-clang-thin
    make LLVM=1 KCFLAGS="-fdebug-prefix-map=$(realpath .)/=" -j`nproc` O=../linux-lto-clang-thin tools/bpf/bpftool
    cp -r {.,../linux-lto-clang-thin}/tools/bpf/bpftool/bash-completion

    # Should be regular ELF and LLVM bitcode respectively
    file ../linux-lto-none/kernel/sched/core.o
    file ../linux-lto-clang-thin/kernel/sched/core.o

    # Get bitcode file list
    cd $EKCFI_WORKDIR/kcfi-ebpf/linux-lto-clang-thin
    for o_file in `find . -type f -name '*.o'`; do
        if grep -q 'LLVM IR bitcode' >/dev/null 2>&1 <<< $(file $o_file); then
            realpath $o_file
        fi
    done | sort | uniq | tee bc.list
}
