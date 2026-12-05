#!/bin/bash
set -ex

THIS_DIR=$( cd -- "$( dirname -- "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )
REPO_ROOT=$(realpath $THIS_DIR/..)

STATICTYPE=${1:-kallgraph}

case $STATICTYPE in
    kallgraph)
        FILESTATIC=$REPO_ROOT/analysis/kallgraph/KallGraph-processed.txt
        ;;
    typm)
        FILESTATIC=$REPO_ROOT/analysis/typm/TyPM-log.txt
        ;;
    *)
        echo "Usage: $0 <kallgraph|typm>"
        exit 1
        ;;
esac

OUTPUT=$REPO_ROOT/ec/stat-log.$STATICTYPE.txt
TMP=$(mktemp "$OUTPUT.XXXXXX")
trap 'rm -f -- "$TMP"' EXIT

# stat.py logs the map to stderr, so capture that stream, not stdout.
python3 $REPO_ROOT/ec/stat.py \
    --statictype $STATICTYPE \
    --filestatic $FILESTATIC \
    --filellvm $REPO_ROOT/analysis/basic/llvm-kcfi-ec-with-sloc.txt \
    --kfuncmap $REPO_ROOT/analysis/basic/function-sloc-and-addresses.txt \
    --link-evidence "$REPO_ROOT/analysis/basic/link-evidence.jsonl" \
    --linux-dir $REPO_ROOT/linux \
    --vmlinux $REPO_ROOT/linux/vmlinux \
    --action gen_cfi \
    > /dev/null 2> "$TMP" || { tail -12 "$TMP" >&2; exit 1; }

set +x
grep -q '^ffff[[:xdigit:]]*,[[:xdigit:]]*,deadbeef$' "$TMP" || {
    tail -10 "$TMP" >&2; echo "No mapped call sites; not publishing $OUTPUT" >&2; exit 1;
}
mv -- "$TMP" "$OUTPUT"
echo "Wrote $OUTPUT"
echo -n "Map lines: "; grep -c "^ffff" $OUTPUT
echo -n "Distinct call sites: "
grep "^ffff" $OUTPUT | cut -d, -f2 | sort -u | wc -l
