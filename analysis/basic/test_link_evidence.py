#!/usr/bin/env python3
"""Real ThinLTO/ELF controls. Run with the analyzer build's matching LLVM."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--llvm-bin", type=Path, required=True)
    p.add_argument("--collector", type=Path, required=True)
    p.add_argument("--ec", type=Path, default=Path(__file__).resolve().parents[2] / "ec")
    args = p.parse_args()
    sys.path.insert(0, str(args.ec.resolve()))
    from static_records import Target, linked_type_id
    from link_projection import LinkEvidence, TargetProjector
    llvm, collector = args.llvm_bin.resolve(), args.collector.resolve()

    with tempfile.TemporaryDirectory(dir=".") as scratch:
        root = Path(scratch).resolve()
        env = dict(os.environ, TMPDIR=str(root))

        def run(*cmd, **kwargs):
            return subprocess.run(cmd, check=True, cwd=root, env=env, **kwargs)

        (root / "shared.h").write_text("static __attribute__((noinline)) int same(int x) { return x+PLUS; }\n")
        (root / "a.c").write_text('''#define PLUS 1
#include "shared.h"
int (*volatile first)(int) = same;
__attribute__((weak,noinline)) int platform(int x) { return x + 3; }
static __attribute__((noinline)) int dead(int x) { return x + 4; }
int unused_provider(int x) { return dead(x); }
''')
        (root / "b.c").write_text('''#define PLUS 2
#include "shared.h"
int (*volatile second)(int) = same;
__attribute__((noinline)) int platform(int x) { return x + 5; }
''')
        (root / "main.c").write_text('''extern int (*volatile first)(int), (*volatile second)(int);
extern int platform(int);
int (*volatile binding)(int) = platform;
int _start(int x) { return first(x) + second(x) + binding(x); }
''')
        (root / "inline.c").write_text('''static __attribute__((always_inline)) int did_inline(int x) { return x+7; }
int live_provider(int x) { return did_inline(x); }
''')
        modules = [root / (stem + ".o") for stem in ("a", "b", "main")]
        for obj in modules:
            run(llvm / "clang", "-O0", "-g", "-fno-pic", "-flto=thin", "-fsanitize=kcfi",
                "-c", obj.with_suffix(".c"), "-o", obj)
        obj = root / "inline.o"
        # Leave the always-inline call for ThinLTO, not the C frontend: its
        # body must be present in the input and live in the combined index.
        run(llvm / "clang", "-O2", "-Xclang", "-disable-llvm-passes", "-g", "-fno-pic", "-flto=thin",
            "-c", obj.with_suffix(".c"), "-o", obj)
        modules.append(obj)
        (root / "bc.list").write_text("".join(str(m) + "\n" for m in modules))
        run(llvm / "ld.lld", "--save-temps", "--emit-relocs", "--export-dynamic-symbol=platform",
            "--export-dynamic-symbol=live_provider",
            "-e", "_start", "-o", "image", *modules)

        def collect(with_index):
            args = [collector, "bc.list", root, "image"]
            if with_index:
                args.append("image.index.bc")
            with (root / "evidence").open("w") as out:
                run(*args, stdout=out)
            return LinkEvidence.load(root / "evidence", root / "image", root / "bc.list", linked_type_id)

        def targets(evidence):
            functions = {}
            for entries in evidence.symbols.values():
                for e in entries:
                    if e.sloc:
                        functions.setdefault(f"{e.sloc}+{e.name}", set()).add(hex(e.addr))
            return TargetProjector(functions, {}, evidence, True)

        ev = collect(True)
        projector = targets(ev)
        a, b = sorted(ev.names["same"])
        t = Target(a.name, a.sloc)
        at, bt = t._replace(module=a.module), t._replace(module=b.module)
        aa, ae, _ = projector.record([at, at])
        bb, be, _ = projector.record([bt])
        assert not ae and not be and len(aa) == len(bb) == 1 and not aa & bb
        assert projector.record([t, t])[:2] == (aa | bb, set())
        assert projector.record([t])[1]
        w, s = sorted(ev.names["platform"], key=lambda d: d.kind, reverse=True)
        assert (w.kind, s.kind) == ("weak", "strong")
        assert projector.record([Target(w.name, w.sloc)]) == (
            {ev.symbols[s.name][0].addr}, set(), {"weak_binding"})
        d, = ev.names["dead"]
        missing = Target(d.name, d.sloc)
        assert d.dead and not ev.symbols[d.name]
        assert projector.record([at, missing]) == (aa, set(), {"local_cu", "verified_absent"})
        assert targets(collect(False)).record([at, missing])[1]
        inline, = ev.names["did_inline"]
        assert not inline.dead and not ev.symbols[inline.name]
        assert projector.record([at, Target(inline.name, inline.sloc)])[1]
        try:
            LinkEvidence.load(root / "evidence", root / "a.o", root / "bc.list", linked_type_id)
        except ValueError as exc:
            assert "different ELF" in str(exc)
        else:
            raise AssertionError("accepted stale link evidence")
        (root / "short.list").write_text(str(modules[0]) + "\n")
        try:
            LinkEvidence.load(root / "evidence", root / "image", root / "short.list", linked_type_id)
        except ValueError as exc:
            assert "different analyzer input list" in str(exc)
        else:
            raise AssertionError("accepted a different analyzer input universe")
        print("PASS: disjoint TU copies, complete-vs-partial raw sets, repeated defining identity, "
              "actual weak/strong binding, ThinLTO-dead vs missing/live-inlined, mismatched ELF/list")


if __name__ == "__main__":
    main()
