#!/usr/bin/env bash
set -euo pipefail
shopt -s nullglob
here=$(cd -- "$(dirname -- "$0")" && pwd)
repo=${EKCFI_WORKDIR:?}/kcfi-ebpf
if (($# > 2)); then echo "Usage: $0 [run-directory [output]]" >&2; exit 1; fi
if (($#)); then
    run=$1
else
    runs=("$repo"/analysis/kallgraph/KallGraph-output/*/)
    if ((${#runs[@]} != 1)); then
        echo "Expected exactly one KallGraph run; pass its directory explicitly" >&2
        exit 1
    fi
    run=${runs[0]}
fi
grep -q '^\[analysis done\]' "$run/log" || { echo "Incomplete run: $run" >&2; exit 1; }
output=${2:-"$repo/analysis/kallgraph/KallGraph-processed.txt"}
tmp=$(mktemp -- "$output.XXXXXX")
trap 'rm -f -- "$tmp"' EXIT
if [[ -f $run/ekcfi-final.jsonl ]]; then
    cp -- "$run/ekcfi-final.jsonl" "$tmp"
else
    round=$(sed -n 's/^\[starting round \([0-9]*\)\].*/\1/p' "$run/log" | tail -1)
    if [[ ! $round =~ ^[1-9][0-9]*$ || ! -f $run/callgraph$round ]]; then
        echo "Missing final numbered graph in $run" >&2; exit 1
    fi
    make -C "$here" kallgraph-postprocess
    list=$run/bc.list
    if [[ ! -f $list ]]; then
        list=$repo/analysis/basic/bc.list
        echo "Legacy run has no saved list; using $list (must match the analyzed bitcode)" >&2
    fi
    "$here/kallgraph-postprocess" "$list" "$repo/linux" \
        "$run/callgraph$round" "$tmp"
fi
expected=$(sed -n 's/^new callgraph size: \([0-9]\+\)$/\1/p' "$run/log" | tail -1)
python3 "$here/../../ec/static_records.py" kallgraph "$tmp" --expected-edges "${expected:-0}"
mv -- "$tmp" "$output"
