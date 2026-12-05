#!/bin/bash
set -Eeuo pipefail

# Run from linux/, as for the other legacy benchmark scripts.
case "${CS_CFG_SOURCE:-dynamic}" in
    dynamic)
        : "${DYNAMIC_SESSION:?Prepare a same-boot four-workload session using artifact/ansible/run_campaign_dynamic.py first}"
        python3 "$DYNAMIC_SESSION/run_campaign_dynamic.py" check --remote-session "$DYNAMIC_SESSION"
        python3 ../tools/dynamic_cfg.py monitor \
            --vmlinux "$PWD/vmlinux" --system-map "$PWD/System.map" \
            --module "$PWD/../mod/ekcfi.ko" \
            --patcher "$PWD/../ekcfi_test/target/release/ekcfi_test" \
            --build-dir "$DYNAMIC_SESSION/build" --cfg "$DYNAMIC_SESSION/union.json" \
            --state-dir "$DYNAMIC_SESSION/state" --report "$DYNAMIC_SESSION/legacy-benchmark-monitor.json" \
            --seconds 0 --quiet-messages -- \
            python3 ../scripts/benchmarks/run_bench.py --output-dir "${RESULTS:-results/callsite-dynamic}" "$@"
        PYTHONPATH="$DYNAMIC_SESSION" python3 - "$DYNAMIC_SESSION/legacy-benchmark-monitor.json" <<'PY'
import json
import sys
from campaign_cfg import require_frozen_report
require_frozen_report(json.load(open(sys.argv[1])), "monitor")
PY
        ;;
    *) echo "CS_CFG_SOURCE must be dynamic" >&2; exit 2 ;;
esac
