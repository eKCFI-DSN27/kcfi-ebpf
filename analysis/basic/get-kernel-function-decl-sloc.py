#!/usr/bin/env python3
"""Like get-kernel-function-sloc-and-addresses.py, but keys every FUNC symbol by
the declaration of the function that owns the symbol, not by the source line
of its first instruction.

llvm-addr2line without -i reports the innermost inlined frame at the entry
address, so a function whose first instruction comes from an inlined helper
is keyed under the helper's header (read_tsc -> asm/msr.h:215,
native_sched_clock -> asm/jump_label.h:55, dst_output -> linux/skbuff.h:1122).
Static analyses (TyPM, KallGraph) name targets by their declaration
(DISubprogram file:line), so those targets never matched. Here one
llvm-symbolizer process resolves all addresses with -i and the outermost
frame's StartFileName:StartLine (= DISubprogram) is used.

Output format is the same: "<relpath>:<line>+<symbol> <addr>", sorted.
usage: get-kernel-function-decl-sloc.py --vmlinux V --output OUT [--symbolizer S]
"""
import argparse, json, os, re, subprocess

ap = argparse.ArgumentParser()
ap.add_argument("--vmlinux", required=True)
ap.add_argument("--output", required=True)
ap.add_argument("--symbolizer", default="llvm-symbolizer")
args = ap.parse_args()
linux_dir = os.path.dirname(os.path.realpath(args.vmlinux)) + "/"

funcs = {}
out = subprocess.run(["readelf", "-s", "-W", args.vmlinux], capture_output=True, text=True, check=True).stdout
for l in out.split("\n"):
    if re.match(r"\s*[0-9]+:", l):
        p = l.split()
        if len(p) >= 8 and p[3] == "FUNC" and p[6] != "UND":
            funcs.setdefault(p[1], []).append(p[-1])

addrs = sorted(funcs)
res = subprocess.run([args.symbolizer, "--obj=" + args.vmlinux, "--output-style=JSON", "-i"],
                     input="\n".join("0x" + a for a in addrs) + "\n",
                     capture_output=True, text=True, check=True).stdout.splitlines()
if len(res) != len(addrs):
    raise ValueError(f"symbolizer returned {len(res)} records for {len(addrs)} addresses")

def rel(p):
    if p.startswith(linux_dir):
        p = p[len(linux_dir):]
    return p

lines = []
for a, js in zip(addrs, res):
    result = json.loads(js)
    if int(result["Address"], 16) != int(a, 16):
        raise ValueError(f"unexpected symbolizer address for {a}: {result['Address']}")
    frames = result.get("Symbol", [])
    sloc = "??:0"
    if frames:
        f = frames[-1]
        fn, ln = f.get("StartFileName"), f.get("StartLine")
        if fn and ln:
            sloc = "%s:%s" % (rel(fn), ln)
    for name in funcs[a]:
        lines.append("%s+%s %s" % (sloc, name, a))
lines.sort()
with open(args.output, "w") as f:
    f.write("\n".join(lines) + "\n")
print("functions:", len(lines))
