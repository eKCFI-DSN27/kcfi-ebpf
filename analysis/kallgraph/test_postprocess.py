"""Integration regression: CLANG and POSTPROCESS must point to matching LLVM builds.
Set KALLGRAPH to the reporting-enabled analyzer with the restored SVF model.
"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


class PublicationTest(unittest.TestCase):
    def test_completed_log_and_footer_do_not_hide_missing_records(self):
        script = Path(__file__).with_name("run-postprocess.sh").resolve()
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            (run / "log").write_text("new callgraph size: 1\n[analysis done] Time since start: 5s\n")
            graph = run / "ekcfi-final.jsonl"
            footer = '{"records":1,"edges":1}\n'
            row = '{"site":"s.c:1","type":null,"targets":[{"name":"real","sloc":"t.c:2"}]}\n'
            graph.write_text(row + footer)
            output = run / "published"
            cmd = ["bash", script, run, output]
            env = dict(os.environ, EKCFI_WORKDIR=tmp)
            subprocess.run(cmd, check=True, capture_output=True, env=env)
            graph.write_text(footer)
            self.assertNotEqual(subprocess.run(cmd, capture_output=True, env=env).returncode, 0)
            self.assertEqual(output.read_text(), row + footer)

    def test_grouped_targets_still_account_for_every_raw_edge(self):
        script = Path(__file__).with_name("run-postprocess.sh").resolve()
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            (run / "log").write_text("new callgraph size: 2\n[analysis done] Time since start: 5s\n")
            output = run / "published"
            target = {"name": "cb", "module": "a.bc", "sloc": "a.c:1", "occurrences": 2}
            row = {"site": "b.c:2", "type": None, "targets": [target]}
            graph = run / "ekcfi-final.jsonl"
            cmd = ["bash", script, run, output]
            env = dict(os.environ, EKCFI_WORKDIR=tmp)
            for copies in (2, 1, 0, -1, True, 2.5):
                with self.subTest(copies=copies):
                    target["occurrences"] = copies
                    graph.write_text(json.dumps(row) + '\n{"records":1,"edges":2}\n')
                    code = subprocess.run(cmd, capture_output=True, env=env).returncode
                    self.assertEqual(code == 0, type(copies) is int and copies == 2)


class IdentityTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.list = self.dir / "bc.list"
        self.output = self.dir / "out.jsonl"
        self.raw = self.dir / "raw"
        self.converter = os.environ.get("POSTPROCESS", Path(__file__).with_name("kallgraph-postprocess"))
        shared = "typedef int (*fn)(int);\nstatic int helper(int n) { return n + %d; }\n"
        src = {"a": shared % 1 + "fn pick_a(void) { return helper; }\n",
               "b": shared % 2 + 'int source_name(void) asm("ir_name");\n'
               "int source_name(void) { return 7; }\nfn pick_b(void) { return helper; }\n",
               "c": "typedef int (*fn)(int);\nextern fn pick_a(void);\n"
               "int via(int n) { return pick_a()(n); }\n"}
        self.compile_modules(src)

    def compile_modules(self, src):
        for name, code in src.items():
            path = self.dir / (name + ".c")
            path.write_text(code)
            subprocess.run([os.environ.get("CLANG", "clang"), "-g", "-O0", "-Xclang",
                            "-no-opaque-pointers", "-emit-llvm", "-c", path, "-o", path.with_suffix(".bc")],
                           check=True)
        self.list.write_text("".join(f"{self.dir}/{m}.bc\n" for m in src))

    def test_name_only_conversion(self):
        self.raw.write_text("./x/../c.c:3\n3\nhelper\nir_name\nabsent\n\n")
        cmd = [self.converter, self.list, self.dir, self.raw, self.output]
        subprocess.run(cmd, check=True, capture_output=True)
        row, footer = map(json.loads, self.output.read_text().splitlines())
        self.assertEqual(footer, {"records": 1, "edges": 3})
        self.assertEqual(row["site"], f"{self.dir}/c.c:3")
        by_name = {t["name"]: t for t in row["targets"]}
        self.assertEqual(by_name["helper"]["error"], "ambiguous_definition")
        self.assertEqual(by_name["absent"]["error"], "missing_definition")
        self.assertEqual(by_name["ir_name"]["sloc"], f"{self.dir}/b.c:4")
        self.raw.write_text("./c.c:3\n2\nhelper\n")
        self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)

    def extern_modules(self):
        self.compile_modules({
            "def": "int target_fn(int x) { return x; }\n",
            "u1": "typedef int (*fn)(int);\nextern int target_fn(int);\nfn p1 = target_fn;\n"
                  "extern fn p2;\nint invoke(int x) { fn p = x ? p1 : p2; return p(x); }\n",
            "u2": "extern int target_fn(int);\nint (*p2)(int) = target_fn;\n",
        })

    def test_legacy_repeated_extern_is_not_a_name_collision(self):
        self.extern_modules()
        self.raw.write_text("u1.c:5\n2\ntarget_fn\ntarget_fn\n\n"
                            "u1.c:6\n4\n" + "target_fn\n" * 4 + "\n")
        subprocess.run([self.converter, self.list, self.dir, self.raw, self.output],
                       check=True, capture_output=True)
        row, impossible, footer = map(json.loads, self.output.read_text().splitlines())
        self.assertEqual(row["targets"], [{"name": "target_fn", "sloc": f"{self.dir}/def.c:1",
                                           "module": str(self.dir / "def.bc"), "occurrences": 2}])
        self.assertEqual(impossible["targets"], [
            {"name": "target_fn", "sloc": None, "error": "ambiguous_definition"}] * 4)
        self.assertEqual(footer, {"records": 2, "edges": 6})

    def test_one_local_body_cannot_resolve_an_external_name(self):
        self.compile_modules({
            "a": "static int cb(int x) { return x; }\nint (*a)(int) = cb;\n",
            "b": "extern int cb(int);\nint (*b)(int) = cb;\n",
        })
        self.raw.write_text("b.c:2\n2\ncb\ncb\n\n")
        subprocess.run([self.converter, self.list, self.dir, self.raw, self.output],
                       check=True, capture_output=True)
        row, footer = map(json.loads, self.output.read_text().splitlines())
        self.assertEqual(row["targets"], [{"name": "cb", "sloc": None, "error": "ambiguous_definition"}] * 2)
        self.assertEqual(footer["edges"], 2)

    @unittest.skipUnless(os.environ.get("KALLGRAPH"), "requires reporting-enabled KallGraph")
    def test_snapshot_uses_solver_definition_for_two_externs(self):
        self.extern_modules()
        subprocess.run([os.environ["KALLGRAPH"], "@" + str(self.list),
                        "-OutputDir=" + str(self.dir / "run"), "-ThreadNum=1"], check=True,
                       capture_output=True)
        run, = (self.dir / "run").iterdir()
        self.assertIn("[analysis done]", (run / "log").read_text())
        row, footer = map(json.loads, (run / "ekcfi-final.jsonl").read_text().splitlines())
        target, = row["targets"]
        self.assertEqual((target["name"], target["module"], target["sloc"], target["occurrences"]),
                         ("target_fn", str(self.dir / "def.bc"), f"{self.dir}/def.c:1", 2))
        self.assertCountEqual(target["declarations"], [
            {"name": "target_fn", "module": str(self.dir / (tu + ".bc"))} for tu in ("u1", "u2")])
        self.assertEqual(footer, {"records": 1, "edges": 2})

    @unittest.skipUnless(os.environ.get("KALLGRAPH"), "requires reporting-enabled KallGraph")
    def test_external_model_is_not_a_program_definition(self):
        self.compile_modules({"s": "extern void *malloc(unsigned long);\n"
                              "static __typeof__(&malloc) volatile alloc = malloc;\n"
                              "void *invoke(unsigned long n) { return alloc(n); }\n"
                              "extern int unknown_cb(int);\nstatic int (*volatile cb)(int) = unknown_cb;\n"
                              "int other(int x) { return cb(x); }\n"})
        subprocess.run([os.environ["KALLGRAPH"], "@" + str(self.list),
                        "-OutputDir=" + str(self.dir / "run"), "-ThreadNum=1"], check=True,
                       capture_output=True)
        run, = (self.dir / "run").iterdir()
        targets = {row["function"]: row["targets"] for row in
                   map(json.loads, (run / "ekcfi-final.jsonl").read_text().splitlines()) if "targets" in row}
        unknown, = targets["other"]
        self.assertEqual((unknown["error"], unknown["sloc"]), ("declaration", None))
        model, = targets["invoke"]
        self.assertEqual((model["error"], model["sloc"]), ("external_model", None))
        self.assertNotEqual(model["module"], str(self.dir / "s.bc"))
        self.assertEqual(model["declarations"], [{"name": "malloc", "module": str(self.dir / "s.bc")}])

    @unittest.skipUnless(os.environ.get("KALLGRAPH"), "requires reporting-enabled KallGraph")
    def test_snapshot_preserves_selected_local_function(self):
        subprocess.run([os.environ["KALLGRAPH"], "@" + str(self.list),
                        "-OutputDir=" + str(self.dir / "run"), "-ThreadNum=1"], check=True,
                       capture_output=True)
        run, = (self.dir / "run").iterdir()
        self.assertIn("[analysis done]", (run / "log").read_text())
        row, footer = map(json.loads, (run / "ekcfi-final.jsonl").read_text().splitlines())
        self.assertEqual(footer, {"records": 1, "edges": 1})
        self.assertEqual((row["module"], row["function"]), (str(self.dir / "c.bc"), "via"))
        self.assertEqual((run / "callgraph1").read_text().split()[1:], ["1", "helper"])
        self.assertEqual(row["targets"], [
            {"name": "helper", "module": str(self.dir / "a.bc"), "sloc": f"{self.dir}/a.c:2"}])


if __name__ == "__main__":
    unittest.main()
