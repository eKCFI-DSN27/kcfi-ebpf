#!/usr/bin/env python3
"""
Gather LLVM-KCFI equivalence class information from vmlinux's eKCFI sideband
sections, as a drop-in replacement for get-llvm-kcfi-ec.py.

That script scanned .text for the inline KCFI check sequence, which the eKCFI
LLVM change removes. The same information is in .kcfi_callsite_hashes and
.kcfi_func_hashes. Output format is unchanged: {caller_addr: [ec_size, hash]}.
"""

import argparse
import json
import struct
import sys
from collections import defaultdict

FUNC_SECTION = ".kcfi_func_hashes"
CALLSITE_SECTION = ".kcfi_callsite_hashes"
RECORD = struct.Struct("<QI")


def read_sections(path, wanted):
    out = {}
    with open(path, "rb") as f:
        if f.read(4) != b"\x7fELF":
            sys.exit(f"{path}: not an ELF file")
        f.seek(40)
        (e_shoff,) = struct.unpack("<Q", f.read(8))
        f.seek(58)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack("<HHH", f.read(6))
        f.seek(e_shoff)
        shdrs = [f.read(e_shentsize) for _ in range(e_shnum)]

        def fields(sh):
            (n,) = struct.unpack_from("<I", sh, 0)
            off, size = struct.unpack_from("<QQ", sh, 24)
            return n, off, size

        _, so, ss = fields(shdrs[e_shstrndx])
        f.seek(so)
        strtab = f.read(ss)
        for sh in shdrs:
            n, off, size = fields(sh)
            name = strtab[n:strtab.find(b"\x00", n)].decode("ascii", "replace")
            if name in wanted:
                f.seek(off)
                out[name] = f.read(size)
    return out


def records(blob, name):
    if len(blob) % RECORD.size:
        sys.exit(f"{name}: size {len(blob)} is not a multiple of {RECORD.size}")
    for i in range(0, len(blob), RECORD.size):
        yield RECORD.unpack_from(blob, i)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--vmlinux", required=True)
    p.add_argument("--output", required=True)
    args = p.parse_args()

    sec = read_sections(args.vmlinux, {FUNC_SECTION, CALLSITE_SECTION})
    for n in (FUNC_SECTION, CALLSITE_SECTION):
        if n not in sec:
            sys.exit(f"{args.vmlinux}: section {n} absent; this vmlinux was not "
                     f"built with the eKCFI sideband patches")

    hash_to_cnt = defaultdict(set)
    for addr, h in records(sec[FUNC_SECTION], FUNC_SECTION):
        hash_to_cnt[h].add(addr)

    ec = {}
    unresolved = 0
    for addr, h in records(sec[CALLSITE_SECTION], CALLSITE_SECTION):
        n = len(hash_to_cnt.get(h, ()))
        if not n:
            unresolved += 1
        ec[f"{addr:x}"] = [n, f"{h:08x}"]

    with open(args.output, "w") as f:
        json.dump(ec, f, indent=2)
    print(f"Wrote {args.output}: {len(ec)} call sites, "
          f"{unresolved} with no matching callee, "
          f"{len(hash_to_cnt)} distinct hashes")


if __name__ == "__main__":
    main()
