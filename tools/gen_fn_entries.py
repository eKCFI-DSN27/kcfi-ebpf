#!/usr/bin/env python3
"""
Generate function entry points from a binary using objdump.
Extracts all function symbols and their entry addresses into fn_entries.txt.

Usage: python3 gen_fn_entries.py <input_binary> [--output fn_entries.txt]
"""

import argparse
import subprocess
from pathlib import Path

def extract_function_entries(binary_path):
    """
    Extract function entry addresses from a binary using objdump disassembly.
    Returns a list of function entry addresses (hex).
    """
    try:
        # Run objdump -d to get disassembly with function symbols
        result = subprocess.run(
            ['objdump', '-d', binary_path],
            capture_output=True,
            text=True,
            check=True
        )
    except FileNotFoundError:
        print("Error: objdump not found. Please install binutils.")
        exit(1)
    except subprocess.CalledProcessError as e:
        print(f"Error running objdump: {e}")
        exit(1)

    function_entries = []
    symbols = set()

    # Parse objdump -d output
    # Function symbols appear as: address <function_name>:
    for line in result.stdout.split('\n'):
        # Look for lines with format: address <symbol>:
        if '<' not in line or '>:' not in line:
            continue

        # Extract address (first token)
        parts = line.split()
        if not parts:
            assert False, "Unexpected line: " + line

        address = parts[0]

        # Skip if not a valid hex address
        try:
            int(address, 16)
        except ValueError:
            assert False, "Unexpected line: " + line

        # Extract symbol name between < and >
        start = line.find('<')
        end = line.find('>')
        if start == -1 or end == -1 or start >= end:
            assert False, "Unexpected line: " + line

        symbol = line[start + 1:end]

        if address in function_entries:
            print(f"Warning: duplicate address {address}")
        function_entries.append(address)

        if symbol in symbols:
            print(f"Warning: duplicate symbol {symbol}")
        symbols.add(symbol)

    return function_entries

def main():
    parser = argparse.ArgumentParser(
        description='Extract function entry addresses from a binary'
    )
    parser.add_argument('input', help='Input binary file')
    parser.add_argument('--output', default='fn_entries.txt',
                        help='Output file (default: fn_entries.txt)')

    args = parser.parse_args()

    # Verify input file exists
    input_path = Path(args.input)
    if not input_path.exists():
        print(f"Error: Input file '{args.input}' not found")
        exit(1)

    print(f"Extracting function entries from '{args.input}'...")
    function_entries = extract_function_entries(str(input_path))

    print(f"Found {len(function_entries)} function entry addresses")

    # Write to output file
    output_path = Path(args.output)
    with open(output_path, 'w') as f:
        for address in sorted(set(function_entries)):
            f.write(f"{address}\n")

    print(f"Wrote {len(function_entries)} function entry addresses to '{output_path}'")

if __name__ == '__main__':
    main()
