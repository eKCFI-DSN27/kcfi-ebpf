"""
Add source code location to the input LLVM-KCFI equivalence class JSON file.

E.g., from

    { ..., "ffffffff81002bad": [ 1774, "a540670c" ], ... }

to

    ffffffff81002bad [1774, 'a540670c'] /users/Alice/kcfi-ebpf/linux/arch/x86/power/cpu.c:136

"""

import json
import subprocess

from multiprocessing import Pool
import multiprocessing
from filelock import FileLock

import os
import argparse
import tempfile

argparser = argparse.ArgumentParser()
argparser.add_argument("--vmlinux", default=os.path.join(
    os.environ.get("EKCFI_WORKDIR"),
    "kcfi-ebpf", "linux", "vmlinux")
)
argparser.add_argument("--input", default=os.path.join(
    os.environ.get("EKCFI_WORKDIR"),
    "kcfi-ebpf", "analysis", "basic", "llvm-kcfi-ec.json")
)
argparser.add_argument("--output", default=os.path.join(
    os.environ.get("EKCFI_WORKDIR"),
    "kcfi-ebpf", "analysis", "basic", "llvm-kcfi-ec-with-sloc.txt")
)
argparser.add_argument("--pool-size", type=int, default=multiprocessing.cpu_count())

args = argparser.parse_args()

vmlinux_path = args.vmlinux

if os.path.exists(args.output):
    print("File already exists: " + args.output)
    exit(1)

with open(args.input, "r") as f:
    caller_addr_to_ec_size_and_hash = json.load(f)

def process_one_caller(caller_json_data):
    global lock

    caller_addr = caller_json_data[0]
    ec_size_and_hash = caller_json_data[1]

    result = subprocess.run(
        [ "llvm-addr2line", "-e", vmlinux_path, caller_addr ],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        print("Not found: " + caller_addr)
    else:
        with lock:
            with open(args.output, "a") as f:
                f.write(caller_addr + " " + str(ec_size_and_hash) + " " + result.stdout.strip() + '\n')

with tempfile.TemporaryDirectory() as tmpdir:
    lock_path = os.path.join(tmpdir, f"{os.path.basename(__file__)}.lock")
    print(f"Lock path: {lock_path}")
    lock = FileLock(lock_path, timeout=2)

    with Pool(args.pool_size) as p:
        p.map(process_one_caller, caller_addr_to_ec_size_and_hash.items())


os.system(f"sort -o {args.output} {args.output}")
