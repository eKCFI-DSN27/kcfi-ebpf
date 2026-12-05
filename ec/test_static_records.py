import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from static_records import Record, Target, faithful_cfi, kallgraph_records, typm_records

# The stdlib also has a module named stat.
spec = importlib.util.spec_from_file_location("ec_stat", Path(__file__).with_name("stat.py"))
ec_stat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ec_stat)

MARKER = "Mapping declaration functions to actual ones...\n"
DONE = "[CallGraph] Done!\n"
IR = 'call void %callback() [ "kcfi"(i32 -1) ]'


def summary(calls, targets):
    return f"@@ Total number of final callees: {targets}\n# Number of indirect calls: {calls}\n"


def block(caller, targets, count=None):
    head = f"[CallGraph] Indirect call: {IR}\nmodule.o\n"
    if caller:
        head += f" [CALLER] {caller} +13 fn();\n  {IR}\n"
    n = len(targets) if count is None else count
    return head + f"\n Indirect-call targets: ({n})\n" + "".join(t + "\n" for t in targets) + "\n"


class StaticRecordsTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "graph"

    def parse(self, text):
        self.path.write_text(text)
        return list(typm_records(self.path, "/kernel"))

    def test_final_phase_boundaries_and_no_debug(self):
        early = block("a.c", ["[TARGET] old.c +2 guessed"])
        final = block("./drivers/../a.c", ["[TARGET] ./b.c +4 real", "[??] no_debug",
                                           "ERROR: print declaration function: external"])
        records = self.parse(early + MARKER + final + "[??] diagnostic\n" + block(None, []) + DONE
                             + summary(2, 3))
        self.assertEqual(records, [
            Record("/kernel/a.c:13", "ffffffff", "module.o",
                   (Target("real", "/kernel/b.c:4"), Target("no_debug", None),
                    Target("external", None, error="declaration"))),
            Record(None, "ffffffff", "module.o", ())])

    def test_reject_partial_phase_and_miscount(self):
        good = block("a.c", [])
        for text in (good + DONE + summary(1, 0), MARKER + good, MARKER + good + DONE,
                     MARKER + good + DONE + "@@ Total number of final callees: 0\n",
                     MARKER + block(None, [], 1) + DONE + summary(1, 1),
                     MARKER + block("a.c", ["[??] extra"], 0) + DONE + summary(1, 0),
                     MARKER + good + DONE + summary(2, 0), MARKER + good + DONE + summary(1, 1)):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.parse(text)

    def test_ir_operand_joins_to_masked_x86_sideband_hash(self):
        text = block("a.c", ["[TARGET] b.c +4 real"]).replace("i32 -1", "i32 -98693133")
        # -98693133 is 0xfa1e0ff3 in the IR; x86 encodes the next value.
        self.assertEqual(faithful_cfi(self.parse(MARKER + text + DONE + summary(1, 1)),
                                     {"/kernel/a.c:13": [("1", "fb", "fa1e0ff4")]},
                                     {"/kernel/b.c:4+real": ["aa"]}), {"fb": ["aa"]})

    def test_project_whole_records_not_source_line_unions(self):
        a = Target("local", "/k/a.c:9", "a.o")
        b = Target("local", "/k/b.c:5", "b.o")
        records = [Record("/k/s:1", "1", None, (a,)), Record("/k/s:1", "2", None, (b,)),
                   Record("/k/s:2", None, None, (a,)), Record("/k/s:2", None, None, (b,)),
                   Record("/k/s:3", None, None, (a, Target("absent", None))),
                   Record("/k/s:4", "1", None, (a,)), Record("/k/s:4", "1", None, (a,))]
        binaries = {"/k/s:1": [("4", "fa", "1"), ("0", "fb", "2")],
                    "/k/s:2": [("7", "fc", "1")], "/k/s:3": [("1", "fd", "1")],
                    "/k/s:4": [("5", "fe", "1"), ("5", "ff", "1")]}
        funcs = {"/k/a.c:9+local.llvm.123": ["aa"], "/k/b.c:5+local": ["bb"]}
        expected = {"fa": ["aa"], "fb": ["bb"], "fe": ["aa"], "ff": ["aa"]}
        for order in (records, reversed(records)):
            self.assertEqual(faithful_cfi(order, binaries, funcs), expected)

    def test_kallgraph_refuses_lossy_or_incomplete_input(self):
        self.path.write_text("/k/s:9->/k/a.c:9:local,\n")
        with self.assertRaisesRegex(ValueError, "lossy"):
            list(kallgraph_records(self.path, "/k"))
        row = {"site": "d/../s:9", "type": 42, "targets": [
            {"name": "local", "sloc": None, "error": "ambiguous_definition"}]}
        self.path.write_text(json.dumps(row) + "\n")
        with self.assertRaisesRegex(ValueError, "footer"):
            list(kallgraph_records(self.path, "/k"))
        with self.path.open("a") as f:
            print('{"records":1,"edges":1}', file=f)
        self.assertEqual(list(kallgraph_records(self.path, "/k")), [
            Record("/k/s:9", "0000002a", None, (Target("local", None, error="ambiguous_definition"),))])

    def test_duplicate_edges_do_not_change_smaller_list_or_header(self):
        rows = ["ffffffff80000002,ffffffff80000100,deadbeef\n",
                "ffffffff80000001,ffffffff80000100,deadbeef\n"]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            ec_stat.generate_min_cfi({"s:1": [("3", "ffffffff80000100", "1")]}, rows + rows)
        self.assertEqual(buf.getvalue().splitlines(True), sorted(rows))
        outputs = []
        for edges in (rows, list(reversed(rows)) + rows):
            self.path.write_text("".join(edges))
            output = self.path.with_suffix(".inc")
            script = Path(__file__).resolve().parents[1] / "ebpf/gen_trace_inc.py"
            subprocess.run([sys.executable, script, "--input", self.path, "--output", output],
                           capture_output=True, check=True)
            outputs.append(output.read_bytes())
        self.assertEqual(*outputs)


if __name__ == "__main__":
    unittest.main()
