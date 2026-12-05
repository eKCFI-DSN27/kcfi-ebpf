import io
import unittest
from unittest.mock import patch

from link_projection import Definition, Entry, LinkEvidence, TargetProjector
from static_records import Record, Target, faithful_cfi


class LinkProjectionTest(unittest.TestCase):
    def setUp(self):
        self.ev = LinkEvidence()
        self.funcs = {}

    def define(self, module, name, line, kind="local", *, dead=False, cu=None):
        d = Definition(module, name, line, cu or module + ".c", kind, dead, name)
        self.ev.defs[line, name].append(d)
        self.ev.names[name].append(d)
        return d

    def symbol(self, d, addr, *, symbol=None, **changes):
        name = symbol or d.name
        e = Entry(name, addr, d.cu, d.sloc, d.debug_name, True, 0, 0, False, False)._replace(**changes)
        self.ev.symbols[d.name].append(e)
        self.funcs.setdefault(d.sloc + "+" + name, []).append(hex(addr))
        return e

    def project_targets(self, targets, distinct=True):
        return TargetProjector(self.funcs, {}, self.ev, distinct).record(targets)

    def test_clones_require_agreement_complete_rows_and_corresponding_type(self):
        d = self.define("a", "foo", "a.c:1")
        self.symbol(d, 0xaa)
        a = Target("foo", d.sloc, "a")
        s = "h.h:2"
        self.ev.calls[s]["a", "1"] = 1
        calls = {s: [("1", f"f{i}", "1") for i in range(3)]}
        self.ev.origins[s, "1"].add(("a.c", "fn"))
        for _, pc, h in calls[s]:
            self.ev.pcs[pc] = (s, h, "a.c", "fn")
        row = Record(s, "1", "a", (a,))
        expected = {f"f{i}": ["aa"] for i in range(3)}
        self.assertEqual(faithful_cfi([row], calls, self.funcs, self.ev), expected)
        self.ev.pcs["f1"] = (s, "1", "native-no-bitcode.c", "fn")
        self.assertEqual(set(faithful_cfi([row], calls, self.funcs, self.ev)), {"f0", "f2"})
        self.ev.pcs["f1"] = self.ev.pcs["f0"]
        self.ev.unlocated["1"].add(("a.c", "fn"))
        self.assertEqual(faithful_cfi([row], calls, self.funcs, self.ev), {})
        self.ev.unlocated["1"] = {("", "")}
        self.assertEqual(faithful_cfi([row], calls, self.funcs, self.ev), {})
        self.ev.unlocated["1"] = {("other.c", "fn")}
        self.assertEqual(faithful_cfi([row], calls, self.funcs, self.ev), expected)
        self.ev.calls[s]["b", "1"] = 1
        self.assertEqual(faithful_cfi([row], calls, self.funcs, self.ev), {})
        self.assertEqual(faithful_cfi([row, row._replace(module="b")], calls, self.funcs, self.ev), expected)
        for r in (row._replace(module="b", targets=()), row._replace(module="b", targets=(Target("bad", None),))):
            self.assertEqual(faithful_cfi([row, r], calls, self.funcs, self.ev), {})
        self.ev.calls[s] = {("b", "2"): 1}
        self.assertEqual(faithful_cfi([row._replace(module=None, type_id=None)], calls, self.funcs, self.ev), {})
        self.ev.calls[s]["a", "1"] = 1
        self.assertEqual(faithful_cfi([row._replace(module=None, type_id=None)], calls, self.funcs, self.ev), {})
        self.assertEqual(faithful_cfi([row], calls, self.funcs, self.ev), expected)

    def test_proven_duplicates_not_unqualified_repetitions(self):
        t = Target("cb", "a.h:1", "a.o")
        p = TargetProjector({"a.h:1+cb": ["aa"]}, {(t.sloc, t.name): {"a.o"}}, None, False)
        self.assertEqual(p.record([t, t]), ({0xaa}, set(), {"repeated_definition"}))
        self.assertTrue(p.record([t._replace(module=None)] * 2)[1])

    def test_unqualified_population_requires_the_actual_analysis_manifest(self):
        self.ev.modules.update({"a.o": "a", "b.o": "b"})
        text = "[CallGraph] Initializing 2 modules #0 Initializing: a.o\n.#1 Initializing: b.o\n"
        with patch("builtins.open", return_value=io.StringIO(text)):
            self.assertTrue(self.ev.checked_typm_universe("log"))
        with patch("builtins.open", return_value=io.StringIO(text.replace("b.o", "c.o"))):
            with self.assertRaisesRegex(ValueError, "module 1"):
                self.ev.checked_typm_universe("log")
        with patch("builtins.open", return_value=io.StringIO("Mapping declaration functions to actual ones...\n")):
            self.assertFalse(self.ev.checked_typm_universe("log"))

    def test_local_subset_full_universe_and_inconclusive_multiplicity(self):
        a = self.define("a.o", "cb", "a.h:1")
        b = self.define("b.o", "cb", a.sloc)
        self.symbol(a, 0xaa)
        self.symbol(b, 0xbb, symbol="cb.llvm.123")
        t = Target(a.name, a.sloc)
        self.assertEqual(self.project_targets([t._replace(module="b.o")] * 2),
                         ({0xbb}, set(), {"local_cu", "repeated_definition"}))
        self.assertEqual(self.project_targets([t, t]), ({0xaa, 0xbb}, set(), {"full_local_set", "local_cu"}))
        self.assertTrue(self.project_targets([t, t], distinct=False)[1])
        self.assertTrue(self.project_targets([t])[1])
        # Two observed addresses and two raw rows, but a third IR definition!
        self.define("c.o", "cb", a.sloc)
        self.assertTrue(self.project_targets([t, t])[1])
        self.assertTrue(self.project_targets([t, t, t])[1])
        # An independently compiled instance of the same CU is not a TU key.
        self.define("other.o", "cb", a.sloc, cu="b.o.c")
        self.assertTrue(self.project_targets([t._replace(module="b.o")])[1])

    def test_weak_binding_requires_real_prevailing_body_and_reference(self):
        w = self.define("w.o", "fallback", "weak.c:3", "weak")
        s = self.define("s.o", "fallback", "arch.c:9", "strong")
        entries = self.ev.symbols[w.name]
        e = self.symbol(s, 0xaa, referenced=True, external=True, visibility=2)
        t = Target(w.name, w.sloc)
        self.assertEqual(self.project_targets([t]), ({0xaa}, set(), {"weak_binding"}))
        for invalid in [e._replace(referenced=False), e._replace(external=False),
                        e._replace(visibility=0), e._replace(cu=w.cu), e._replace(binding=2)]:
            entries[:] = [invalid]
            self.assertTrue(self.project_targets([t])[1])
        entries[:] = [e]
        self.ev.other.add(w.name)
        self.assertTrue(self.project_targets([t])[1])
        self.ev.other.clear()
        self.define("z.o", w.name, "unrelated.c:1", "local")
        self.assertTrue(self.project_targets([t])[1])

    def test_missing_symbol_is_not_dead(self):
        a = self.define("a.o", "present", "a.c:1")
        self.symbol(a, 0xaa)
        absent = self.define("b.o", "gone", "b.c:4", dead=True)
        missing = self.define("c.o", "unknown", "c.c:2")
        t = lambda d: Target(d.name, d.sloc)
        self.assertEqual(self.project_targets([t(a), t(absent)]), ({0xaa}, set(), {"verified_absent"}))
        self.assertTrue(self.project_targets([t(a), t(missing)])[1])
        self.symbol(absent, 0xbb)
        self.assertTrue(self.project_targets([t(a), t(absent)])[1])
        del self.funcs[absent.sloc + "+" + absent.name]
        self.assertTrue(self.project_targets([t(a), t(absent)])[1])

    def test_diagnostics_distinguish_empty_missing_and_verified_absent(self):
        gone = self.define("a", "gone", "a.c:1", dead=True)
        unknown = self.define("a", "unknown", "a.c:2")
        binary, records = {}, []
        for i, targets in enumerate(((), (Target(gone.name, gone.sloc),), (Target(unknown.name, unknown.sloc),))):
            s, pc = f"caller.c:{i+1}", f"f{i}"
            records.append(Record(s, "1", "a", targets))
            self.ev.calls[s]["a", "1"] = 1
            self.ev.origins[s, "1"].add(("caller.c", "fn"))
            self.ev.pcs[pc] = (s, "1", "caller.c", "fn")
            binary[s] = [("1", pc, "1")]
        with self.assertLogs("static_records") as logged:
            self.assertEqual(faithful_cfi(records, binary, self.funcs, self.ev), {})
        for reason in ("site_analyzer_empty=1", "site_link_empty=1", "site_unmappable_target=1"):
            self.assertIn(reason, logged.output[-1])
