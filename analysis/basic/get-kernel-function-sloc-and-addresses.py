"""
Run "readelf -s -W vmlinux" and filter FUNC symbols, then run "llvm-addr2line"
to get the source location for each.

FIXME what's the difference of "readelf -s -W", "objdump -d", and "nm"?
"""

import subprocess
import re
import os
import argparse
import multiprocessing
import json
from multiprocessing import Pool
from filelock import FileLock
import tempfile

def run_addr2line(addr, vmlinux_path):
    sloc = ""
    result = subprocess.run(
        [ "llvm-addr2line", "-e", vmlinux_path, addr ],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        print(f"Error running llvm-addr2line -e {vmlinux_path} {addr}")
        exit(1)
    else:
        sloc = result.stdout.strip()
    return sloc

def get_kernel_func_address(vmlinux_path):
    addr_to_func_map = {}
    result = subprocess.run(
        [ "readelf", "-s", "-W", vmlinux_path ],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        print(f"Error running readelf -s -W {vmlinux_path}")
        exit(1)

    """
    Example output:

    Symbol table '.symtab' contains 234905 entries:
       Num:    Value          Size Type    Bind   Vis      Ndx Name
         0: 0000000000000000     0 NOTYPE  LOCAL  DEFAULT  UND
         ...
        32: ffffffff81000150   241 FUNC    LOCAL  DEFAULT    1 verify_cp
    """
    for l in result.stdout.split("\n"):
        if re.match(r"\s*[0-9]+:", l):
            name = l.split()[-1]
            addr = l.split()[1]
            type = l.split()[3]
            if type != "FUNC":
                continue
            if addr in addr_to_func_map:
                addr_to_func_map[addr].append(name)
            else:
                addr_to_func_map[addr] = [ name ]
    return addr_to_func_map

def append_srcline(addr, names, vmlinux_path, output):
    sloc = run_addr2line(addr, vmlinux_path)
    sloc = sloc.replace("/".join(vmlinux_path.split("/")[:-1])+"/", "")
    for name in names:
        name = sloc+"+"+name
        with lock:
            with open(args.output, "a") as f:
                f.write(name + " " + addr + '\n')

argparser = argparse.ArgumentParser()

argparser.add_argument("--vmlinux", default=os.path.join(
    os.environ.get("EKCFI_WORKDIR"),
    "kcfi-ebpf", "linux", "vmlinux")
)
argparser.add_argument("--addr-to-func-map", default=os.path.join(
    os.environ.get("EKCFI_WORKDIR"),
    "kcfi-ebpf", "analysis", "basic", "addr-to-func-map.json")
)
argparser.add_argument("--output", default=os.path.join(
    os.environ.get("EKCFI_WORKDIR"),
    "kcfi-ebpf", "analysis", "basic", "function-sloc-and-addresses.txt")
)
argparser.add_argument("--pool-size", type=int, default=multiprocessing.cpu_count())

args = argparser.parse_args()

if os.path.exists(args.output):
    print("File already exists: " + args.output)
    exit(1)

if not os.path.exists(args.addr_to_func_map):
    addr_to_func_map = get_kernel_func_address(args.vmlinux)
    json.dump(addr_to_func_map, open(args.addr_to_func_map, "w"), indent=2)
else:
    addr_to_func_map = json.load(open(args.addr_to_func_map))

with tempfile.TemporaryDirectory() as tmpdir:
    lock_path = os.path.join(tmpdir, f"{os.path.basename(__file__)}.lock")
    print(f"Lock path: {lock_path}")
    lock = FileLock(lock_path, timeout=2)

    with Pool(args.pool_size) as p:
        p.starmap(append_srcline,
            [(addr, names, args.vmlinux, args.output) for addr, names in addr_to_func_map.items()])


os.system(f"sort -o {args.output} {args.output}")
