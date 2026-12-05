#!/bin/bash
set -euo pipefail
export LC_ALL=C

# Get bitcode file list

# FIXME shall we include .vmlinux.export.o? Disassembling it looks like
# pure data sections but it does affect the number of callees identified
# by TyPM.
cd "$EKCFI_WORKDIR/kcfi-ebpf/linux"
output=$EKCFI_WORKDIR/kcfi-ebpf/analysis/basic/bc.list
tmp=$(mktemp "$output.XXXXXX")
trap 'rm -f -- "$tmp"' EXIT
find . -type f -name '*.o' -print0 | while IFS= read -r -d '' o_file; do
    format=$(file -b -- "$o_file")
    if [[ $format == *"LLVM IR bitcode"* ]]; then
        realpath -- "$o_file"
    fi
done | sort -u > "$tmp"
[[ -s $tmp ]] || { echo "No LLVM bitcode objects in $PWD" >&2; exit 1; }
mv -- "$tmp" "$output"
cat -- "$output"
