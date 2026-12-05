#!/usr/bin/env bash

if [ $# -lt 1 ]; then
    echo "Usage: $0 --lebench <root directory of lebench>"
    exit 1
fi

while [[ $# -gt 0 ]]; do
    key="$1"
    case $key in
        --lebench)
            LEBENCH_DIR="$2"
            shift 2
            ;;
        --output)
            OUTPUT_DIR="$2"
            shift 2
            ;;
        --help)
            echo "Usage: $0 --lebench <root directory of lebench>"
            exit 0
            ;;
        *)
            echo "Unknown option: $key"
            exit 1
            ;;
    esac
done

LEBENCH_DIR=$( realpath "$LEBENCH_DIR" )
if [ ! -d "$LEBENCH_DIR" ]; then
    echo "Error: Directory $LEBENCH_DIR does not exist."
    exit 1
fi

cd "$LEBENCH_DIR" || { echo "Failed to change directory to $LEBENCH_DIR"; exit 1; }
if [ ! -f "get_kern.py" ] || [ ! -f "run.py" ]; then
    echo "Error: get_kern.py or run.py not found in $LEBENCH_DIR"
    exit 1
fi

python3 get_kern.py > /dev/null
if [ ! -f "kern_list" ]; then
    echo "Error: kern_list file not found after running get_kern.py"
    exit 1
fi
echo "Finished getting kernel list."

export LEBENCH_DIR="$LEBENCH_DIR"

LEBENCH_START_TIMESTAMP="$(date +%s)"
if [ -z "$OUTPUT_DIR" ]; then
    LEBENCH_OUTPUT=$(python3 run.py --lebench $LEBENCH_DIR 2>/dev/null)
else
    OUTPUT_DIR=$( realpath -m "$OUTPUT_DIR" )
    echo "Output directory set to $OUTPUT_DIR"
    LEBENCH_OUTPUT=$(python3 run.py --lebench $LEBENCH_DIR --output $OUTPUT_DIR 2>/dev/null)
fi
LEBENCH_END_TIMESTAMP="$(date +%s)"

LEBENCH_EXEC=$((LEBENCH_END_TIMESTAMP - LEBENCH_START_TIMESTAMP))
LEBENCH_MIN=$((LEBENCH_EXEC / 60))
LEBENCH_SEC=$((LEBENCH_EXEC % 60))

echo "LEBench completed in $(printf "%02d:%02d" $LEBENCH_MIN $LEBENCH_SEC)."
echo "Output: $LEBENCH_OUTPUT"
# if [ ! -z "$COPY_DIR" ]; then
#     echo "Copying results to $COPY_DIR"
#     cp $OUTPUT_DIR $COPY_DIR
# fi
