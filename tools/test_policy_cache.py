import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest
import uuid

from policy_cache import check, manifest, record_results

HERE = Path(__file__).resolve().parent


class PolicyCacheTests(unittest.TestCase):
    def setUp(self):
        self.root = HERE / (".policy-cache-test-" + uuid.uuid4().hex)
        self.root.mkdir()
        self.addCleanup(shutil.rmtree, self.root)
        self.obj = self.root / "policy.o"
        self.obj.write_bytes(b"compiled object")
        self.sidecar = Path(str(self.obj) + ".cache.json")

    def test_requires_matching_mode_hash_and_sidecar_even_after_staging(self):
        with self.assertRaises(FileNotFoundError):
            check(self.obj, "off")
        self.sidecar.write_text(json.dumps(manifest(self.obj, "off")))
        check(self.obj, "off")
        with self.assertRaisesRegex(ValueError, "mismatch"):
            check(self.obj, "on")
        staged = self.root / "policy.o.typm"
        shutil.copyfile(self.obj, staged)
        shutil.copyfile(self.sidecar, str(staged) + ".cache.json")
        check(staged, "off")
        staged.write_bytes(b"stale or replaced object")
        with self.assertRaisesRegex(ValueError, "mismatch"):
            check(staged, "off")

    def test_make_rebuilds_for_mode_switches_and_rejects_bad_flags(self):
        compiler = self.root / "compiler.py"
        compiler.write_text(
            "from pathlib import Path\nimport sys\n"
            "Path(sys.argv[sys.argv.index('-o') + 1]).write_text(' '.join(sys.argv[1:]))\n")
        for mode, value in ((None, "0"), ("on", "1"), ("off", "0")):
            command = ["make", "--no-print-directory", "-f", str(HERE.parent / "ebpf/Makefile"),
                       "-o", "traces.inc", "-o", "trace_data.txt", "policy_kern.o",
                       f"CC=python3 {compiler}", "LLVM_STRIP=true"]
            if mode is not None:
                command.append(f"POLICY_CACHE={mode}")
            # The real recipe uses ../tools/policy_cache.py, just as from ebpf/.
            build = self.root / "ebpf"
            build.mkdir(exist_ok=True)
            (self.root / "tools").mkdir(exist_ok=True)
            shutil.copyfile(HERE / "policy_cache.py", self.root / "tools/policy_cache.py")
            (build / "policy_kern.c").touch()
            environment = {key: value for key, value in os.environ.items() if key != "POLICY_CACHE"}
            result = subprocess.run(command, cwd=build, capture_output=True, text=True,
                                    env=environment)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            obj = build / "policy_kern.o"
            self.assertIn(f"-DEKCFI_POLICY_CACHE={value}", obj.read_text())
            check(obj, mode or "off")
        result = subprocess.run(command + ["POLICY_CACHE=invalid"], cwd=build,
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must be off or on", result.stderr)

    def test_makefile_default_goal_is_all_not_dynamic_cfg(self):
        result = subprocess.run(
            ["make", "--no-print-directory", "-n", "-B", "-f", str(HERE.parent / "ebpf/Makefile")],
            cwd=HERE.parent / "ebpf",
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("DYNAMIC_OUT", result.stdout + result.stderr)
        self.assertIn("policy_kern.o", result.stdout)
        self.assertIn("policy_fn_type_kern.o", result.stdout)

    def test_legacy_results_cannot_mix_modes_or_relabel_historical_data(self):
        root = self.root / "results"
        record_results(root, "off", {})
        record_results(root, "off", {})
        with self.assertRaisesRegex(ValueError, "changed"):
            record_results(root, "on", {})
        (root / "policy-cache.json").unlink()
        (root / "old-measurement").touch()
        with self.assertRaisesRegex(ValueError, "Unrecorded"):
            record_results(root, "off", {})


if __name__ == "__main__":
    unittest.main()
