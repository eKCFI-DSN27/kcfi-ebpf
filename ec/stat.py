#== Warning: please specify the path of linux source. [^[[34mCALLER^[[0m] ./include/linux/poll.h +49
#
#         Indirect-call targets: (6)
#== Warning: please specify the path of linux source. [^[[34mTARGET^[[0m] io_uring/poll.c +646
#== Warning: please specify the path of linux source. [^[[34mTARGET^[[0m] io_uring/poll.c +535
#== Warning: please specify the path of linux s
#

import os
import sys
import re
import argparse
import logging
import collections

import util
from static_records import faithful_cfi, kallgraph_records, linked_type_id, source_line, typm_records
from link_projection import LinkEvidence

logger = logging.getLogger(__name__)

def mlta_results(filename):
  results = {}
  with open(filename, "r") as f:
    data = f.readlines()

  for i in range(0, len(data)):
    d = data[i].strip()
    if "[CALLER]" in d.split():
      source = d.split()[-2] + d.split()[-1].replace("+", ":")
      t = data[i+2].strip()
      targetscnt = t.split()[-1].replace('(',"").replace(')', "")
      if source in results:
        logger.debug("MLTA source already encountered: " + source)
        if results[source] != targetscnt:
          logger.debug("  MLTA count differ: " + source + " " + results[source] + " != " + targetscnt)
        #exit(1)
      results[source] = targetscnt 

  return results

class typm_data:
  def __init__(self):
    self.targetlist = {}
    self.byhash = {}

def inferred_results(records):
    results, modules = {}, {}
    for r in records:
        targets = {}
        for t in r.targets:
            if t.error in ("ambiguous_definition", "missing_definition"):
                logger.warning("Inferred policy: dropping %s target %s at %s", t.error, t.name, r.site)
                continue
            targets[(t.sloc or "??:0") + "+" + t.name] = t.name
        if r.type_id and r.module:
            modules.setdefault((os.path.normpath(r.module), r.type_id), {}).update(targets)
        if r.site:
            site = results.setdefault(r.site, typm_data())
            site.targetlist.update(targets)
            if r.type_id:
                site.byhash.setdefault(r.type_id, {}).update(targets)
    return results, modules


def llvmcfi_results(filename, root):
    results, seen = {}, {}
    with open(filename) as f:
        for n, line in enumerate(f, 1):
            m = re.fullmatch(r"([0-9a-fA-F]+) \[(\d+), '([0-9a-fA-F]{1,8})'\] (.+)", line.strip())
            if not m:
                raise ValueError(f"{filename}:{n}: invalid LLVM call site: {line!r}")
            addr, cnt, h, loc = m.groups()
            addr, h, loc = f"{int(addr, 16):x}", h.lower().zfill(8), source_line(loc, root)
            if addr in seen:
                if seen[addr] != (loc, cnt, h):
                    raise ValueError(f"{filename}:{n}: conflicting records for {addr}")
                continue
            seen[addr] = loc, cnt, h
            results.setdefault(loc, []).append((cnt, addr, h))
    return results

def cmp(static_r, llvm_r):
    less = 0
    eq = 0
    gr = 0

    for src,v in llvm_r.items():
        if src not in static_r:
            logger.debug("not found: " + src)
            continue

        if len(v) != len(static_r[src]):
            logger.debug("mismatch: " + src + " " + str(v) + " " + str(static_r[src]))
            continue

        for i in range(0, len(v)):
            if int(v[i][0]) < int(static_r[src][i][0]):
                less += 1
                logger.info("LESS: " + src + " " + str(v[i]) + " " + str(static_r[src][i]) + ", hashval: " + v[i][2])
            elif int(v[i][0]) == int(static_r[src][i][0]):
                eq += 1
            elif int(v[i][0]) > int(static_r[src][i][0]):
                gr += 1
                logger.info("GREATER: " + src + " " + str(v[i][0]) + " " + str(static_r[src][i][0]))

    logger.info("Total: " + str(len(llvm_r)))
    logger.info("LLVM Less than: " + str(less))
    logger.info("LLVM Eq to: " + str(eq))
    logger.info("LLVM Greater than: " + str(gr))

def get_addr2line(addr, vmlinuxpath):
    LLVM = os.path.join(os.environ.get("EKCFI_WORKDIR", ""), "kcfi-ebpf/llvm-project/build/bin")
    srcline = ""
    returncode, outStr, errStr = util.runCommand(LLVM+"/llvm-addr2line -e "+vmlinuxpath+ " " + addr)
    if returncode != 0:
        logger.error("Not found: " + addr)
    else:
        srcline = outStr.strip()
    return srcline

def get_kernel_func_address(vmlinuxpath):
    funcmap = {}

    returncode, outStr, errStr = util.runCommand("readelf -s -W " + vmlinuxpath)
    if returncode != 0:
        logger.error("readelf error: " + vmlinuxpath)

    for l in outStr.split("\n"):
        if re.match(".[0-9]+:", l):
            name = l.split()[-1]
            addr = l.split()[1]
            type = l.split()[3]
            if type != "FUNC":
                continue
            srcline = get_addr2line(addr, vmlinuxpath)
            srcline = srcline.replace("/".join(vmlinuxpath.split("/")[:-1])+"/", "")
            name = srcline+"+"+name
            if name in funcmap:
                logger.debug(name + " already in map at addr: " + str(funcmap[name]))
                funcmap[name].append(addr)
            else:
                funcmap[name] = []
                funcmap[name].append(addr)
    return funcmap

# (source file, function name) -> kernel_func_map keys. A key
# "src:line+name[.suffix]" is indexed under its exact source file and its
# full name and every prefix of the name that ends before a '.', so foo
# matches foo, foo.llvm.123, foo.isra.0, foo.cold.
kernel_func_by_src_name = {}

def read_kernel_func_address(kfuncmappath, root):
    funcmap = {}
    with open(kfuncmappath) as f:
        for line in f:
            key, addr = line.rsplit(None, 1)
            loc, name = key.rsplit("+", 1)
            funcmap.setdefault(source_line(loc, root) + "+" + name, []).append(addr)
    kernel_func_by_src_name.clear()
    for key in funcmap:
        src, rest = key.rsplit(":", 1)
        parts = rest.split("+", 1)[1].split(".")
        for i in range(1, len(parts) + 1):
            kernel_func_by_src_name.setdefault((src, ".".join(parts[:i])), []).append(key)
    return funcmap

def get_in_kernel_func_map(tgsrcline_name, kernel_func_map):
    """Map a static-analysis target "src:line+name" to kernel_func_map keys.

    Same rules as the original regex over all keys -- same source file and
    name (optionally with a .suffix), one candidate accepted if its line is
    within 5000, several only those within 5 lines -- but the file must match
    exactly. The regex was unanchored, so fs/inode.c also matched
    fs/hugetlbfs/inode.c, and it returned [] (silently dropping the target,
    never trying the fallbacks) when several candidates were all too far."""
    sloc, name = tgsrcline_name.rsplit("+", 1)
    src, line = sloc.rsplit(":", 1)
    m = kernel_func_by_src_name.get((src, name), [])
    if len(m) == 1:
        line1 = m[0].split(":")[1].split("+")[0]
        if abs(int(line) - int(line1)) < 5000:
            return [m[0]]
        logger.error(tgsrcline_name + " (" + str(abs(int(line) - int(line1))) + ") 1 found but line no. off by too much, really not found!")
        return None
    elif len(m) == 0:
        logger.error(tgsrcline_name + " no matches, really not found!")
        return None
    # multiple match, but if we find a very close line number, then it's the winner!
    r = []
    for m1 in m:
        line1 = m1.split(":")[1].split("+")[0]
        if abs(int(line) - int(line1)) < 5:
            r.append(m1)
        else:
            logger.error(tgsrcline_name + " (" + str(abs(int(line) - int(line1))) + ") many found but line no. off by too much, skipping " + m1)
    return r or None

# Function name -> kernel_func_map keys, for the name-only fallback. A key
# "src:line+name[.suffix]" is indexed under its full name and under every
# prefix that ends before a '.', the same names get_in_kernel_func_map's
# regex accepts (foo matches foo and foo.llvm.123).
kernel_func_by_name = {}

def build_func_name_index(kernel_func_map):
    kernel_func_by_name.clear()
    for key in kernel_func_map:
        full = key.split("+", 1)[1]
        parts = full.split(".")
        for i in range(1, len(parts) + 1):
            kernel_func_by_name.setdefault(".".join(parts[:i]), []).append(key)

def get_by_name(tgsrcline_name):
    """Name-only lookup, used when the source location does not match (e.g. the
    analysis reports a weak sys_ni.c stub but the binary has the real
    definition elsewhere). Only a unique match is accepted."""
    name = tgsrcline_name.split("+")[-1]
    keys = kernel_func_by_name.get(name, [])
    return [keys[0]] if len(keys) == 1 else None

# Sorted function start addresses, to find the function enclosing a call site.
func_starts = []

def build_func_starts(kernel_func_map):
    global func_starts
    func_starts = sorted({int(a, 16) for addrs in kernel_func_map.values() for a in addrs})

def enclosing_func(addr):
    import bisect
    i = bisect.bisect_right(func_starts, int(addr, 16)) - 1
    return func_starts[i] if i >= 0 else None

def line0_targets(srcline, caller, hash, ind_calls, stat):
    """Line-0 call sites (the compiler merged identical calls and dropped the
    line) cannot be matched by source line. Use the union of the static
    targets of call sites with the same KCFI type hash in the same binary
    function, else in the same source file."""
    file = srcline.rsplit(":", 1)[0]
    func = enclosing_func(caller)
    same_func, same_file = {}, {}
    for s, v in ind_calls.items():
        if s.endswith(":0") or s not in stat:
            continue
        for (_, c, h) in v:
            if h != hash:
                continue
            targets = stat[s].byhash.get(hash, stat[s].targetlist)
            if enclosing_func(c) == func:
                same_func.update(targets)
            if s.rsplit(":", 1)[0] == file:
                same_file.update(targets)
    if same_func:
        return same_func, "function"
    if same_file:
        return same_file, "file"
    return None, None

class KcfiTypes:
    """KCFI type classes read from vmlinux's eKCFI sideband sections
    (.kcfi_func_hashes / .kcfi_callsite_hashes, see tools/gen_fn_type_inc.py):
    the set of functions whose type hash equals a call site's. Any target a
    call site can legitimately reach is in that set -- a call outside it
    would fail the kernel's own KCFI type check."""
    def __init__(self, vmlinuxpath):
        sys.path.insert(0, os.path.join(EKCFI_ROOT, "tools"))
        import gen_fn_type_inc as g
        secs = g.read_elf_sections(vmlinuxpath)
        self.h2f = {h: fs for h, fs in g.collect_targets(secs).items()}
        self.f2h = {f: h for h, fs in self.h2f.items() for f in fs}

    def legal(self, hash):
        return self.h2f.get(int(hash, 16), set())

def symbolize_inlined(addrs, vmlinuxpath, symbolizer):
    """addr (hex str) -> inline frames (innermost first) from llvm-symbolizer."""
    import json, subprocess
    if not addrs:
        return {}
    out = subprocess.run([symbolizer, "--obj=" + vmlinuxpath, "--output-style=JSON", "-i"],
                         input="\n".join("0x" + a for a in addrs) + "\n",
                         capture_output=True, text=True, check=True).stdout.splitlines()
    return {a: json.loads(o).get("Symbol", []) for a, o in zip(addrs, out)}

def line0_module_targets(frames, hash, modules):
    """Line-0 call site: the compiler merged several indirect calls (e.g. the
    read_iter/write_iter calls of do_iter_readv_writev, both inlined from
    fs.h) into one instruction and the merged instruction has no line. Those
    calls were all compiled in the bitcode module of a function in the
    site's inline chain, so take the union of the TyPM targets of every
    indirect call of the same KCFI type in those modules."""
    tl, mods = {}, []
    for f in frames:
        fn = os.path.normpath(f.get("FileName", ""))
        if fn.endswith(".c"):
            mod = fn[:-2] + ".o"
            if (mod, hash) in modules:
                mods.append(mod)
                tl.update(modules[(mod, hash)])
    return (tl, mods) if tl else (None, mods)

def generate_cfi(ind_calls, stat, kernel_func_map, modules, kcfi=None, kcfi_filter=False,
                 kcfi_fallback=False, vmlinuxpath=None, symbolizer=None):
    build_func_name_index(kernel_func_map)
    build_func_starts(kernel_func_map)
    # entry address -> symbol base names, for the name + type fallback
    addr_names = {}
    for key, addrs in kernel_func_map.items():
        name = key.split("+", 1)[1]
        for a in addrs:
            addr_names.setdefault(int(a, 16), set()).update({name, name.split(".")[0]})
    line0_callers = [c for s, v in ind_calls.items() if s.endswith(":0") for (_, c, _) in v]
    frames = symbolize_inlined(line0_callers, vmlinuxpath, symbolizer) if symbolizer else {}

    counts = collections.Counter()
    cfi = {}
    for srcline, v in ind_calls.items():
        line0 = srcline.endswith(":0")
        for (cnt, caller, hash) in v:
            legal = kcfi.legal(hash) if kcfi else set()
            tglist, how = None, None
            if srcline in stat:
                bh = getattr(stat[srcline], "byhash", {})
                if hash in bh:
                    tglist, how = bh[hash], "sloc_hash"
                else:
                    tglist, how = stat[srcline].targetlist, "sloc_only"
            elif line0:
                tglist, mods = line0_module_targets(frames.get(caller, []), hash, modules)
                if tglist is not None:
                    how = "line0_module"
                    logger.warning("for caller: " + caller + " line 0, targets from same-type calls in module(s) " + " ".join(mods))
                else:
                    tglist, how = line0_targets(srcline, caller, hash, ind_calls, stat)
                    if tglist is not None:
                        how = "line0_" + how
                        logger.warning("for caller: " + caller + " line 0, targets from same-hash call sites in same " + how)
            if tglist is None:
                if kcfi_fallback and legal:
                    counts["site_kcfi_fallback_unresolved"] += 1
                    logger.warning(srcline + " callsite not found in static analysis results, caller: " + caller + "; using its KCFI type class (" + str(len(legal)) + ")")
                    how, tglist = None, {}
                else:
                    counts["site_unresolved"] += 1
                    logger.warning(srcline + " callsite not found in static analysis results, caller: " + caller)
                    continue
            if how:
                counts["site_" + how] += 1
            seen = set()
            targets = []
            def add(a):
                if a not in seen:
                    seen.add(a)
                    targets.append(a)
            for tgsrcline_name, _ in tglist.items():
                newtgsrcline_name = get_in_kernel_func_map(tgsrcline_name, kernel_func_map)
                if newtgsrcline_name is None:
                    newtgsrcline_name = get_by_name(tgsrcline_name)
                    if newtgsrcline_name is not None:
                        counts["target_by_name"] += 1
                        logger.warning("for caller: " + caller + " target " + tgsrcline_name + " matched by name to " + newtgsrcline_name[0])
                if newtgsrcline_name is None:
                    # Name + type: functions of the call site's KCFI type
                    # with this name (static functions sharing a name in
                    # several files, whose recorded file does not match).
                    tname = tgsrcline_name.split("+")[-1]
                    cand = sorted(a for a in legal if tname in addr_names.get(a, ()))
                    if cand:
                        counts["target_by_name_and_type"] += 1
                        logger.warning("for caller: " + caller + " target " + tgsrcline_name + " matched by name and KCFI type to " + " ".join("%x" % a for a in cand))
                        for a in cand:
                            add(a)
                        continue
                    # Drop this target only; the call site keeps the rest.
                    counts["target_dropped"] += 1
                    logger.warning("for caller: " + caller + " target " + tgsrcline_name + " not in kernel_func_map, dropping target")
                    continue
                for n in newtgsrcline_name:
                    for target_addr in kernel_func_map[n]:
                        add(int(target_addr, 16))
            if kcfi_filter:
                # TyPM's type matching is looser than KCFI's (it reports
                # e.g. serial8250_pm for up->port.serial_out); a target of
                # another KCFI type cannot be called from this site. Targets
                # without a KCFI type hash are kept. (Also applies when no
                # vmlinux function has the site's type: then nothing is kept
                # and the site is left out, like gen_fn_type_inc.py does.)
                kept = [a for a in targets if kcfi.f2h.get(a, int(hash, 16)) == int(hash, 16)]
                counts["edges_type_filtered"] += len(targets) - len(kept)
                targets = kept
            if how is None:
                targets = sorted(legal)
            elif not targets:
                if kcfi_fallback and legal:
                    counts["site_kcfi_fallback_empty"] += 1
                    logger.warning("for caller: " + caller + " " + srcline + " (" + how + ") resolved no targets; using its KCFI type class (" + str(len(legal)) + ")")
                    targets = sorted(legal)
                else:
                    counts["site_empty"] += 1
                    logger.warning("for caller: " + caller + " " + srcline + " (" + how + ") resolved no targets")
                    continue
            for a in targets:
                target_addr = "%x" % a
                cfi.setdefault(caller, []).append(target_addr)
    logger.warning("GEN_CFI_COUNTS policy=inferred " + " ".join(k + "=" + str(n) for k, n in sorted(counts.items())))
    return cfi

def generate_min_cfi(llvm_r, data):
    cfi = collections.defaultdict(set)
    for line in data:
        if m := re.fullmatch(r"([0-9a-f]+),([0-9a-f]+),deadbeef", line.strip()):
            cfi[m[2]].add(m[1])
        elif line.lstrip().startswith("ffff"):
            raise ValueError(f"Invalid static edge: {line.rstrip()}")
    counts = {caller: int(n) for sites in llvm_r.values() for n, caller, _ in sites}
    for caller in sorted(cfi):
        if caller in counts and len(cfi[caller]) < counts[caller]:
            for target in sorted(cfi[caller]):
                print(f"{target},{caller},deadbeef")


def compare_cfis(cfi, cfi_llvm):
    less = 0
    greater = 0
    equal = 0
    notfound = 0

    for srcline, v in cfi_llvm.items():
        for (cnt, caller, hash) in v:
            if caller not in cfi:
                notfound += 1
                continue
            if len(cfi[caller]) < int(cnt):
                less += 1
            elif len(cfi[caller]) > int(cnt):
                greater += 1
            elif len(cfi[caller]) == int(cnt):
                equal += 1

    logger.info(str(less) + " less than llvm")
    logger.info(str(greater) + " greater than llvm")
    logger.info(str(equal) + " equal in llvm")
    logger.info(str(notfound) + " notfound in llvm")


if __name__ == "__main__":
    logging.basicConfig(format='%(message)s', level=logging.DEBUG)

    EKCFI_ROOT = os.environ.get("EKCFI_ROOT", os.path.realpath(os.path.join(os.path.dirname(__file__), "..")))

    parser = argparse.ArgumentParser(description='Analyze and generate CFIs.')
    parser.add_argument('--statictype', type=str)
    parser.add_argument('--filellvm', type=str,
                        default=os.path.join(EKCFI_ROOT, "analysis", "basic", "llvm-kcfi-ec-with-sloc.txt"))
    parser.add_argument('--filestatic', type=str)
    parser.add_argument('--vmlinux', type=str, default=os.path.join(EKCFI_ROOT, "linux", "vmlinux"))
    parser.add_argument('--kfuncmap', type=str,
                        default=os.path.join(EKCFI_ROOT, "analysis", "basic", "function-sloc-and-addresses.txt"))
    parser.add_argument('--link-evidence', help="IR/ELF census from analysis/basic/link-evidence "
                        "(default: use link-evidence.jsonl next to --kfuncmap when present)")
    parser.add_argument('--bc-list',
                        help="Complete ordered analyzer input manifest, validated with --link-evidence")
    parser.add_argument('--linux-dir', type=str, default=os.path.join(EKCFI_ROOT, "linux"))
    parser.add_argument('--action', type=str, default="gen_cfi")
    parser.add_argument('--mincfi', type=str)
    # Join each TyPM call site to the KCFI call site of the same source line
    # and type (always on for typm), and with these:
    #   --kcfi-filter    drop targets whose KCFI type differs from the call site's
    #   --kcfi-fallback  call sites the static analysis resolves no target for
    #                    get their KCFI type class instead of being left out
    #                    (absent call sites are only logged by the policy)
    parser.add_argument('--kcfi-filter', action='store_true')
    parser.add_argument('--kcfi-fallback', action='store_true')
    parser.add_argument('--infer-targets', action='store_true',
                        help="Use the inferred policy (line-zero unions, name fallbacks, partial targets); "
                             "also implied by --kcfi-filter or --kcfi-fallback")
    parser.add_argument('--symbolizer', type=str,
                        default=os.path.join(EKCFI_ROOT, "llvm-project", "build", "bin", "llvm-symbolizer"))

    args = parser.parse_args()

    linux_dir = os.path.abspath(args.linux_dir)

    staticfilename = args.filestatic
    llvmfilename = args.filellvm
    statictype = args.statictype

    llvm_r = llvmcfi_results(llvmfilename, linux_dir)
    if args.action == "gen_min_cfi":
        with open(args.mincfi, "r") as f:
            data = f.readlines()
        generate_min_cfi(llvm_r, data)
    elif statictype == "mlta" and args.action == "compare":
        cmp(mlta_results(staticfilename), llvm_r)
    elif statictype in ("typm", "kallgraph") and args.action in ("gen_cfi", "compare"):
        inferred = args.infer_targets or args.kcfi_filter or args.kcfi_fallback
        records = (typm_records(staticfilename, linux_dir) if statictype == "typm" else
                   kallgraph_records(staticfilename, linux_dir, allow_lossy=inferred))
        kernel_func_map = read_kernel_func_address(args.kfuncmap, linux_dir)
        if inferred:
            stat, modules = inferred_results(records)
            kcfi = KcfiTypes(args.vmlinux) if (args.kcfi_filter or args.kcfi_fallback) else None
            cfi = generate_cfi(llvm_r, stat, kernel_func_map, modules, kcfi=kcfi, kcfi_filter=args.kcfi_filter,
                               kcfi_fallback=args.kcfi_fallback, vmlinuxpath=args.vmlinux,
                               symbolizer=args.symbolizer if os.path.exists(args.symbolizer) else None)
        else:
            nearby = os.path.join(os.path.dirname(args.kfuncmap), "link-evidence.jsonl")
            path = args.link_evidence or (nearby if os.path.isfile(nearby) else None)
            if path:
                bc_list = args.bc_list or os.path.join(os.path.dirname(path), "bc.list")
                evidence = LinkEvidence.load(path, args.vmlinux, bc_list, linked_type_id)
            else:
                logger.warning("STATIC_LINK_EVIDENCE unavailable; using declaration-only projection")
                evidence = None
            full_typm = statictype == "typm" and evidence and evidence.checked_typm_universe(staticfilename)
            cfi = faithful_cfi(records, llvm_r, kernel_func_map, evidence, distinct_unqualified=bool(full_typm))
        if args.action == "gen_cfi":
            for caller in sorted(cfi, key=lambda a: int(a, 16)):
                for target in sorted(cfi[caller], key=lambda a: int(a, 16)):
                    logger.info("%s,%s,deadbeef", target, caller)
        compare_cfis(cfi, llvm_r)
    else:
        parser.error("unsupported --action and --statictype combination")
