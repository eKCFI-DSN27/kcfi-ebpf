#!/usr/bin/env python3
"""
Generate the fn_type CFI policy map from a linked vmlinux.

Joins the two eKCFI sideband sections on the KCFI type hash:

  .kcfi_func_hashes      {u64 callee_entry_addr, u32 hash} per instrumented
                         function (a legal indirect-call target).
  .kcfi_callsite_hashes  {u64 callsite_addr, u32 hash} per KCFI-checked
                         indirect call site.

For each call site the legal target set is every function sharing its hash.
Emitted as a ragged table (one callee_pool[] plus an offset/count per site)
consumed by policy_fn_type_user.c.

Usage: python3 gen_fn_type_inc.py <vmlinux> [--output fn_type.inc]
"""

import argparse
import struct
import sys
from collections import defaultdict
from pathlib import Path

FUNC_SECTION = ".kcfi_func_hashes"
CALLSITE_SECTION = ".kcfi_callsite_hashes"

# Both sections store packed {u64 addr, u32 hash} = 12-byte records.
RECORD = struct.Struct("<QI")
RECORD_SIZE = RECORD.size


def read_elf_sections(path):
    """Return {section_name: bytes} for the two sections we care about.

    Parses the ELF64 section header table directly (no external deps) and
    reads each wanted section straight from its file offset. The relocations
    against these non-ALLOC sections have already been applied to the on-disk
    data in a linked vmlinux, so the stored addresses are the link-time
    virtual addresses.
    """
    wanted = {FUNC_SECTION, CALLSITE_SECTION}
    out = {}

    with open(path, "rb") as f:
        ident = f.read(16)
        if ident[:4] != b"\x7fELF":
            sys.exit(f"{path}: not an ELF file")
        if ident[4] != 2:  # EI_CLASS != ELFCLASS64
            sys.exit(f"{path}: only 64-bit ELF is supported")

        # ELF64 header: e_shoff @40, e_shentsize @58, e_shnum @60, e_shstrndx @62.
        f.seek(40)
        (e_shoff,) = struct.unpack("<Q", f.read(8))
        f.seek(58)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack("<HHH", f.read(6))

        f.seek(e_shoff)
        shdrs = [f.read(e_shentsize) for _ in range(e_shnum)]

        def shdr_fields(sh):
            # sh_name @0 (u32), sh_offset @24 (u64), sh_size @32 (u64).
            (sh_name,) = struct.unpack_from("<I", sh, 0)
            sh_offset, sh_size = struct.unpack_from("<QQ", sh, 24)
            return sh_name, sh_offset, sh_size

        # Section-header string table holds the section names.
        _, str_off, str_size = shdr_fields(shdrs[e_shstrndx])
        f.seek(str_off)
        shstrtab = f.read(str_size)

        def name_at(off):
            end = shstrtab.find(b"\x00", off)
            return shstrtab[off:end].decode("ascii", "replace")

        for sh in shdrs:
            sh_name, sh_offset, sh_size = shdr_fields(sh)
            name = name_at(sh_name)
            if name in wanted:
                f.seek(sh_offset)
                out[name] = f.read(sh_size)

    return out


def parse_records(blob, section_name):
    if len(blob) % RECORD_SIZE != 0:
        sys.exit(f"{section_name}: size {len(blob)} is not a multiple of "
                 f"{RECORD_SIZE}")
    for i in range(0, len(blob), RECORD_SIZE):
        addr, h = RECORD.unpack_from(blob, i)
        yield addr, h


def collect_targets(sections):
    """hash -> {function entry address}"""
    hash_to_funcs = defaultdict(set)
    for addr, h in parse_records(sections.get(FUNC_SECTION, b""), FUNC_SECTION):
        hash_to_funcs[h].add(addr)
    return hash_to_funcs


def collect_callsites(sections):
    """[(callsite address, expected hash)]"""
    return list(parse_records(sections.get(CALLSITE_SECTION, b""),
                              CALLSITE_SECTION))


def build_table(callsites, hash_to_funcs, max_callees=None):
    by_site = {}
    dropped = 0
    for site, h in callsites:
        callees = hash_to_funcs.get(h)
        if not callees:
            dropped += 1
            continue
        if max_callees is not None and len(callees) > max_callees:
            # Truncating would let real targets fault, so leave the site out
            # of the map entirely; the eBPF side treats an unknown call site
            # as allowed rather than as a violation.
            dropped += 1
            continue
        by_site[site] = sorted(callees)
    return sorted(by_site.items()), dropped


def write_inc(path, table):
    """Emit the policy as a ragged table: fixed-width would not fit.

    Type-hash equality is coarse, so the largest target sets run to well over
    a thousand functions. A fixed-width callees[] array, as traces.inc uses,
    would therefore cost nr_callsites * max_targets * 8 bytes -- hundreds of
    megabytes of static data for a table holding a few million useful bytes.
    Instead every target set is concatenated into one pool and each call site
    records an offset and a count into it. That also lets the loader size
    each inner BPF map to the call site it belongs to.
    """
    nr = len(table)
    width = max((len(c) for _, c in table), default=0) or 1
    edges = sum(len(c) for _, c in table)

    with open(path, "w") as f:
        w = f.write
        w("/* Auto-generated by tools/gen_fn_type_inc.py -- do not edit. */\n")
        w("/* fn_type CFI policy: indirect call site -> legal target set, */\n")
        w("/* joined from .kcfi_callsite_hashes and .kcfi_func_hashes in */\n")
        w("/* vmlinux. Consumed by policy_fn_type_user.c. */\n\n")
        w(f"#define NR_CALLSITES {nr}\n")
        w(f"#define NR_CALLEES_MAX {width}\n")
        w(f"#define NR_CALLEE_EDGES {edges}\n\n")

        w("/* Concatenated target sets, indexed by call_trace[].off. */\n")
        w(f"static const unsigned long long callee_pool[{edges}] = {{\n")
        col = 0
        for _, callees in table:
            for c in callees:
                w("\t" if col == 0 else " ")
                w(f"{c:#x}ULL,")
                col += 1
                if col == 6:
                    w("\n")
                    col = 0
        if col:
            w("\n")
        w("};\n\n")

        w("static const struct {\n"
          "\tunsigned long long caller;\n"
          "\tunsigned int off;\n"
          "\tunsigned int n;\n"
          f"}} call_trace [{nr}] = {{\n")
        off = 0
        for site, callees in table:
            w(f"\t{{ {site:#x}ULL, {off}, {len(callees)} }},\n")
            off += len(callees)
        w("};\n")
    return nr, width, edges


def main():
    p = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("vmlinux", help="linked vmlinux ELF")
    p.add_argument("--output", default="fn_type.inc", help="output .inc file")
    p.add_argument("--max-callees", type=int, default=None,
                   help="skip call sites whose target set exceeds this")
    p.add_argument("--stats", action="store_true",
                   help="report the target-set distribution and exit without "
                        "writing anything")
    args = p.parse_args()

    if not Path(args.vmlinux).exists():
        sys.exit(f"Input file '{args.vmlinux}' not found")

    sections = read_elf_sections(args.vmlinux)
    for name in (FUNC_SECTION, CALLSITE_SECTION):
        if name not in sections:
            sys.exit(f"{args.vmlinux}: section {name} absent; this vmlinux was "
                     f"not built with the eKCFI sideband patches")

    hash_to_funcs = collect_targets(sections)
    callsites = collect_callsites(sections)
    nr_preambles = sum(len(v) for v in hash_to_funcs.values())

    if not callsites:
        sys.exit("no call sites recovered; refusing to write an empty policy")
    if not hash_to_funcs:
        sys.exit("no targets recovered; refusing to write an empty policy")

    if args.stats:
        sizes = sorted((len(hash_to_funcs.get(h, ())) for _, h in callsites),
                       reverse=True)
        n = len(sizes)
        print(f"__cfi_ preambles:        {nr_preambles}")
        print(f"distinct type hashes:    {len(hash_to_funcs)}")
        print(f"call sites recovered:    {n}")
        print(f"unresolved (no target):  {sum(1 for s in sizes if s == 0)}")
        print(f"total edges:             {sum(sizes)}")
        print(f"mean target set:         {sum(sizes)/n:.3f}")
        print(f"median target set:       {sizes[n//2]}")
        print(f"p90 / p99 target set:    {sizes[n//10]} / {sizes[n//100]}")
        print(f"max target set:          {sizes[0]}")
        for cap in (16, 32, 64, 128, 256, 512, 1024):
            over = sum(1 for s in sizes if s > cap)
            mib = n * cap * 8 / (1 << 20)
            print(f"  cap {cap:>5}: {over:>6} sites dropped, "
                  f"array {mib:>8.1f} MiB")
        return

    table, dropped = build_table(callsites, hash_to_funcs, args.max_callees)
    if not table:
        sys.exit("every call site was dropped; refusing to write an empty policy")
    nr, width, edges = write_inc(args.output, table)
    if dropped:
        print(f"note: {dropped} call sites dropped (no matching target, or "
              f"over --max-callees)", file=sys.stderr)
    print(f"Wrote {args.output}: {nr} call sites, {edges} edges, "
          f"max target set {width}")


if __name__ == "__main__":
    main()
