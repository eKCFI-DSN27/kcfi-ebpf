#!/bin/bash

THIS_DIR=$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )

set -ex

cd $THIS_DIR

# The call-site symbolizer appends and refuses to start if its output exists.
rm -f "$EKCFI_WORKDIR/kcfi-ebpf/analysis/basic/llvm-kcfi-ec-with-sloc.txt"

# 20s
/usr/bin/time -v bash get-bc-list.sh

# 36s
/usr/bin/time -v python3 get-kcfi-ec-from-sections.py \
    --vmlinux $EKCFI_WORKDIR/kcfi-ebpf/linux/vmlinux \
    --output $EKCFI_WORKDIR/kcfi-ebpf/analysis/basic/llvm-kcfi-ec.json

# FIXME 968 instances of the below warning
#
# Caller's hash doesn't have any corresponding callee:
#   Callee hash: 50d2e462
#          ffffffff810fd7e9: 41 ba 9e 1b 2d af            movl    $0xaf2d1b9e, %r10d      # imm = 0xAF2D1B9E
#          ffffffff810fd7ef: 45 03 53 fc                  addl    -0x4(%r11), %r10d
#          ffffffff810fd7f3: 74 02                        je      0xffffffff810fd7f7 <kmsg_dump+0x67>
#   UD2 -> ffffffff810fd7f5: 0f 0b                        ud2
#          ffffffff810fd7f7: 4c 89 d8                     movq    %r11, %rax
#          ffffffff810fd7fa: 0f 1f 44 00 08               nopl    0x8(%rax,%rax)
#          ffffffff810fd7ff: 41 ff d3                     callq   *%r11
#
# Caller's hash doesn't have any corresponding callee:
#   Callee hash: 1dd8d9c6
#          ffffffff811098cf: 41 ba 3a 26 27 e2            movl    $0xe227263a, %r10d      # imm = 0xE227263A
#          ffffffff811098d5: 44 03 50 fc                  addl    -0x4(%rax), %r10d
#          ffffffff811098d9: 74 02                        je      0xffffffff811098dd <irq_find_matching_fwspec+0x9d>
#   UD2 -> ffffffff811098db: 0f 0b                        ud2
#          ffffffff811098dd: 48 89 c0                     movq    %rax, %rax
#          ffffffff811098e0: 0f 1f 44 00 08               nopl    0x8(%rax,%rax)
#          ffffffff811098e5: ff d0                        callq   *%rax

# 3min
/usr/bin/time -v python3 add-sloc-to-llvm-kcfi-ec.py \
    --vmlinux $EKCFI_WORKDIR/kcfi-ebpf/linux/vmlinux \
    --input $EKCFI_WORKDIR/kcfi-ebpf/analysis/basic/llvm-kcfi-ec.json \
    --output $EKCFI_WORKDIR/kcfi-ebpf/analysis/basic/llvm-kcfi-ec-with-sloc.txt \
    --pool-size $(nproc)

# llvm-kcfi-ec-with-sloc.txt should be deterministic except Linux directory name
# may be different in the $EKCFI_WORKDIR part across different setups.

# TyPM/KallGraph report function declarations, not the innermost source
# line at the first instruction (which can belong to an inlined helper).
/usr/bin/time -v python3 get-kernel-function-decl-sloc.py \
    --vmlinux "$EKCFI_WORKDIR/kcfi-ebpf/linux/vmlinux" \
    --symbolizer "$EKCFI_WORKDIR/kcfi-ebpf/llvm-project/build/bin/llvm-symbolizer" \
    --output "$EKCFI_WORKDIR/kcfi-ebpf/analysis/basic/function-sloc-and-addresses.txt"

make link-evidence
evidence="$EKCFI_WORKDIR/kcfi-ebpf/analysis/basic/link-evidence.jsonl"
partial="$evidence.partial.$$"
(set -o noclobber; : > "$partial")
trap 'rm -f -- "$partial"' EXIT
./link-evidence bc.list "$EKCFI_WORKDIR/kcfi-ebpf/linux" \
    "$EKCFI_WORKDIR/kcfi-ebpf/linux/vmlinux" > "$partial"
mv -- "$partial" "$evidence"
