#!/usr/bin/env bash

set -euo pipefail

if [ -z "$EKCFI_WORKDIR" ]; then
    echo "Error: EKCFI_WORKDIR environment variable is not set."
    exit 1
fi

# if [ $# -lt 1 ]; then
#     echo "Usage: $0 --output <output directory>"
#     exit 1
# fi

# while [[ $# -gt 0 ]]; do
#     key="$1"
#     case $key in
#         --output)
#             OUTPUT_DIR=$2
#             shift 2
#             ;;
#         --try-init)
#             TRY_INIT="y"
#             shift 1
#             ;;
#         --help)
#             echo "Usage: $0 --output <output directory> [--try-init]"
#             exit 0
#             ;;
#         *)
#             echo "Unknown option: $key"
#             exit 1
#             ;;
#     esac
# done

LEBENCH_ROOT=$EKCFI_WORKDIR/kcfi-ebpf/benchmarks/LEBench
LEBENCH_GETKERN=$LEBENCH_ROOT/get_kern.py
LEBENCH_RUN=$LEBENCH_ROOT/run.py

yesno() {
    while true; do
        read -p "$1 [y/n]: " yn
        yn=${yn:-y}
        case $yn in
            [Yy]* ) echo "y"; break;;
            [Nn]* ) echo "n"; break;;
            * ) echo "Please answer yes or no.";;
        esac
    done
}

noyes() {
    while true; do
        read -p "$1 [y/n]: " yn
        yn=${yn:-n}
        case $yn in
            [Yy]* ) echo "y"; break;;
            [Nn]* ) echo "n"; break;;
            * ) echo "Please answer yes or no.";;
        esac
    done
}

CLONE="n"
if [ ! -d "$LEBENCH_ROOT" ] || [ -z "$(ls -A "$LEBENCH_ROOT" 2>/dev/null)" ]; then
    CLONE=$(yesno "LEBench directory is empty. Do you want to clone the repository?")
    if [ $CLONE = "n" ]; then
        echo "LEBench is required. Exiting."
        exit 1
    fi
fi

BUILD="n"
# TODO: build

if [ $CLONE = "y" ]; then
    echo "Cloning LEBench repository..."
    git clone https://github.com/eKCFI-DSN27/LEBench.git "$LEBENCH_ROOT"
    cd "$LEBENCH_ROOT"
    git switch ekcfi
    cd "$PWD"
fi

if [ $BUILD = "y" ]; then
    echo "Building LEBench..."
    
fi

if [ ! -f "$LEBENCH_GETKERN" ] || [ ! -f "$LEBENCH_RUN" ]; then
    echo "Error: get_kern.py or run.py not found in $LEBENCH_ROOT."
    exit 1
fi

# cd "$LEBENCH_ROOT"

# python3 "$LEBENCH_GETKERN" > /dev/null
# if [ ! -f "kern_list" ]; then
#     echo "Error: Failed to generate kernel list."
#     exit 1
# fi

# echo "Running LEBench..."

# LEBENCH_START=$(date +%s)
# if [ -z "$OUTPUT_DIR" ]; then
#     LEBENCH_OUTPUT=$(python3 "$LEBENCH_RUN" --lebench $LEBENCH_ROOT)
# else
#     mkdir -p "$OUTPUT_DIR"
#     echo "Output will be saved to $OUTPUT_DIR"
#     LEBENCH_OUTPUT=$(python3 "$LEBENCH_RUN" --lebench $LEBENCH_ROOT --output "$OUTPUT_DIR")
# fi
# LEBENCH_END=$(date +%s)

# LEBENCH_EXEC=$((LEBENCH_END - LEBENCH_START))
# LEBENCH_MINUTES=$((LEBENCH_EXEC / 60))
# LEBENCH_SECONDS=$((LEBENCH_EXEC % 60))

# echo "LEBench completed in $(printf "%02d:%02d" $LEBENCH_MINUTES $LEBENCH_SECONDS)."
# echo -e "LEBench output:$LEBENCH_OUTPUT"
