import copy
import importlib.util
import io
import json
from pathlib import Path
import shutil
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("dynamic_cfg", Path(__file__).with_name("dynamic_cfg.py"))
cfg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cfg)


class SnapshotTests(unittest.TestCase):
    # Use the project directory rather than a system temporary directory.
    def setUp(self):
        self.path = Path(__file__).with_name(".dynamic-test-cfg.json")
        self.addCleanup(lambda: self.path.unlink(missing_ok=True))
        self.provenance = {"boot_id": "same-boot", "kernel": "same-image", "module": "same-instance"}
        self.rows = [["0xffffffff81000001", "0xffffffff81000002", "0xffffffff81000003", 3],
                     ["0xffffffff82000001", "0xffffffff81000002", "0xffffffff81000004", 1]]
        self.counters = dict.fromkeys(cfg.FIELDS, 0)
        self.counters.update(calls=4, learned=2, existing=2)

    def write(self, rows=None, counters=None, provenance=None):
        self.path.write_text(json.dumps(cfg.seal(
            provenance or self.provenance, rows or self.rows, counters or self.counters)))

    def test_roundtrip_preserves_parent_and_full_addresses(self):
        self.write()
        self.assertEqual(cfg.load_snapshot(self.path, self.provenance), self.rows)

    def test_different_boot_image_or_module_refused(self):
        self.write()
        for field in self.provenance:
            changed = {**self.provenance, field: "different"}
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "provenance"):
                cfg.load_snapshot(self.path, changed)

    def test_corrupt_duplicate_and_truncated_identity_refused(self):
        self.write()
        value = json.loads(self.path.read_text())
        value["payload"]["edges"][0][2] = "0xffffffff80000005"
        self.path.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "checksum"):
            cfg.load_snapshot(self.path, self.provenance)
        for rows in ([self.rows[0], self.rows[0]],
                     [["0x10000000000000000", *self.rows[0][1:]]]):
            self.write(rows=rows)
            with self.assertRaises(ValueError):
                cfg.load_snapshot(self.path, self.provenance)

    def test_map_or_capture_errors_and_incomplete_exports_refused(self):
        for field in ("stack_errors", "update_errors", "calls", "learned", "hits"):
            counters = copy.copy(self.counters)
            counters[field] += 1
            self.write(counters=counters)
            with self.subTest(field=field), self.assertRaises(ValueError):
                cfg.load_snapshot(self.path, self.provenance)

    def test_capacity_and_zero_observations_refused(self):
        value = cfg.seal(self.provenance, self.rows, self.counters)
        value["payload"]["capacity"] -= 1
        value["sha256"] = cfg.hashlib.sha256(cfg.canonical(value["payload"])).hexdigest()
        self.path.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "capacity"):
            cfg.load_snapshot(self.path, self.provenance)
        rows = copy.deepcopy(self.rows)
        rows[0][3] = 0
        self.write(rows=rows)
        with self.assertRaisesRegex(ValueError, "observation"):
            cfg.load_snapshot(self.path, self.provenance)

    def test_sideband_audit_reports_exclusions_and_refuses_missing_patch(self):
        base = 0xffffffff81000000
        text = b"\x90" + bytes.fromhex("0f1f440008") + b"\x90"
        blob = cfg.struct.pack("<QI", base + 6, 1) + cfg.struct.pack("<QI", base + 100, 1)
        with patch.object(cfg, "elf_section_info", return_value=(base, text)), \
                patch.object(cfg, "elf_section", return_value=blob):
            audit = cfg.instrumentation("unused")
            self.assertEqual(audit["text_instrumented_callsites"], 1)
            self.assertEqual(audit["outside_text_not_patched"], 1)
        with patch.object(cfg, "elf_section_info", return_value=(base, text)), \
                patch.object(cfg, "elf_section", return_value=cfg.struct.pack("<QI", base + 5, 1)):
            with self.assertRaisesRegex(ValueError, "missing=1 extra=1"):
                cfg.instrumentation("unused")


class UnionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).with_name(".dynamic-union-test")
        self.root.mkdir()
        self.addCleanup(lambda: shutil.rmtree(self.root))
        self.identity = {"boot_id": "same", "module_instance_inode": 123}
        self.first = self.root / "first.json"
        self.second = self.root / "second.json"
        self.output = self.root / "union.json"
        self.a = ["0xffffffff81000001", "0xffffffff81000002", "0xffffffff81000003", 3]
        self.b = ["0xffffffff82000001", "0xffffffff81000002", "0xffffffff81000003", 2]
        self.write(self.first, [self.a])
        self.write(self.second, [self.a, self.b])

    def write(self, path, rows, identity=None):
        counters = dict.fromkeys(cfg.FIELDS, 0)
        counters.update(calls=sum(row[3] for row in rows), learned=len(rows))
        counters["existing"] = counters["calls"] - counters["learned"]
        cfg.write_json(path, cfg.seal(identity or self.identity, rows, counters))

    def test_union_merges_counts_but_keeps_full_parent_context(self):
        report = cfg.union_snapshots([self.first, self.second], self.output)
        self.assertEqual(cfg.load_snapshot(self.output, self.identity),
                         [[*self.a[:3], 6], self.b])
        self.assertEqual(report["overlapping_rows"], 1)
        self.assertEqual(report["aggregated_observations"], 8)

    def test_union_refuses_different_boot_or_module(self):
        for field in self.identity:
            self.write(self.second, [self.a], {**self.identity, field: "different"})
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "provenance"):
                cfg.union_snapshots([self.first, self.second], self.output)
            self.assertFalse(self.output.exists())

    def test_union_refuses_corrupt_input(self):
        value = json.loads(self.second.read_text())
        value["payload"]["edges"][0][3] += 1
        self.second.write_text(json.dumps(value))
        with self.assertRaisesRegex(ValueError, "checksum"):
            cfg.union_snapshots([self.first, self.second], self.output)
        self.assertFalse(self.output.exists())

    def test_union_refuses_capacity_and_count_overflow(self):
        self.write(self.second, [self.b])
        with patch.object(cfg, "CAPACITY", 1):
            for path in (self.first, self.second):
                value = json.loads(path.read_text())
                value["payload"]["capacity"] = 1
                value["sha256"] = cfg.hashlib.sha256(cfg.canonical(value["payload"])).hexdigest()
                path.write_text(json.dumps(value))
            with self.assertRaisesRegex(ValueError, "bounded map"):
                cfg.union_snapshots([self.first, self.second], self.output)
        self.write(self.first, [[*self.a[:3], (1 << 64) - 1]])
        self.write(self.second, [self.a])
        with self.assertRaisesRegex(ValueError, "overflows"):
            cfg.union_snapshots([self.first, self.second], self.output)
        self.assertFalse(self.output.exists())

    def test_union_refuses_overwriting_snapshot(self):
        with self.assertRaisesRegex(ValueError, "new CFG"):
            cfg.union_snapshots([self.first, self.second], self.first)


class MarginTests(unittest.TestCase):
    def test_counter_free_phases_keep_timing_without_accounting_or_selector(self):
        process = unittest.mock.Mock(returncode=0)
        process.poll.return_value = 0
        with patch.object(cfg.subprocess, "Popen", return_value=process), \
                patch.object(cfg.time, "sleep"):
            phases = cfg.run_phases(["true"], 0, None)
        self.assertEqual([phase["name"] for phase in phases], ["idle-pre", "workload", "idle-post"])
        self.assertTrue(all(phase["complete"] for phase in phases))
        self.assertTrue(all(phase["counters_start"] is None and phase["counters_end"] is None
                            for phase in phases))

    def test_phase_order_and_exact_estimated_margins(self):
        clock = [0.]
        counters = dict.fromkeys(cfg.FIELDS, 0)
        counters.update(calls=1, learned=1)
        process = unittest.mock.Mock(returncode=0)
        process.poll.return_value = 0
        def sleep(seconds):
            clock[0] += seconds
        with patch.object(cfg.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(cfg.time, "sleep", side_effect=sleep), \
                patch.object(cfg.subprocess, "Popen", return_value=process):
            phases = cfg.run_phases(["true"], 35, lambda: counters)
        self.assertEqual([p["name"] for p in phases], ["idle-pre", "workload", "idle-post"])
        self.assertEqual([phases[i]["elapsed_seconds"] for i in (0, 2)], [3.5, 3.5])
        self.assertTrue(all(p["complete"] for p in phases))

    def test_capture_error_stops_owned_workload_and_retains_failed_phase(self):
        counters = dict.fromkeys(cfg.FIELDS, 0)
        bad = {**counters, "update_errors": 1}
        samples = iter([counters, counters, counters, counters, bad])
        clock = [0.]
        process = unittest.mock.Mock(pid=123, returncode=None)
        process.poll.return_value = None
        def sleep(seconds):
            clock[0] += seconds
        with patch.object(cfg.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(cfg.time, "sleep", side_effect=sleep), \
                patch.object(cfg.subprocess, "Popen", return_value=process), \
                patch.object(cfg.os, "killpg") as kill, \
                patch.object(cfg, "write_json") as write:
            with self.assertRaisesRegex(ValueError, "capture/map errors"):
                cfg.run_phases(["workload"], 1, lambda: next(samples), "phases.json")
        kill.assert_called_once_with(123, cfg.signal.SIGTERM)
        self.assertFalse(write.call_args.args[1]["phases"][-1]["complete"])
        self.assertEqual(write.call_args.args[1]["phases"][-1]["name"], "workload")

    def test_workload_failure_does_not_run_post_margin(self):
        counters = dict.fromkeys(cfg.FIELDS, 0)
        process = unittest.mock.Mock(returncode=7)
        process.poll.return_value = 7
        clock = [0.]
        with patch.object(cfg.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(cfg.time, "sleep", side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)), \
                patch.object(cfg.subprocess, "Popen", return_value=process), \
                patch.object(cfg, "write_json") as write:
            with self.assertRaisesRegex(RuntimeError, "workload failed: 7"):
                cfg.run_phases(["false"], 1, lambda: counters, "phases.json")
        self.assertEqual(len(write.call_args.args[1]["phases"]), 2)


class BackendTests(unittest.TestCase):
    def test_production_configuration_needs_no_config_or_stats_map_writes(self):
        bpf = cfg.BPF.__new__(cfg.BPF)
        bpf.accounting_enabled = False
        bpf.config = -2
        bpf.lib = unittest.mock.Mock()
        bpf.configure(1, False)
        self.assertEqual(bpf.lib.method_calls, [])
        with self.assertRaisesRegex(ValueError, "production object"):
            bpf.configure(2, False)
        bpf.accounting_enabled = True
        with self.assertRaisesRegex(ValueError, "must not contain accounting"):
            bpf.configure(1, False)
        self.assertEqual(bpf.lib.method_calls, [])


class ReuseTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(__file__).with_name(".dynamic-reuse-test")
        self.root.mkdir()
        self.addCleanup(lambda: shutil.rmtree(self.root))
        self.args = SimpleNamespace(
            mode="learn", state_dir=self.root / "state", cfg=self.root / "first.json",
            reuse_clean_module=False, build_dir="unused", quiet_messages=False,
            patcher="unused", vmlinux="unused", command=[], seconds=0, report=None,
            estimated_workload_seconds=None, phase_log=None)
        self.identity = {"boot_id": "same", "loaded_modules": ["owned"]}

    def test_fixed_monitor_has_no_accounting_but_preserves_frozen_checks(self):
        rows = [["0x1", "0x2", "0x3", 1]]
        training = dict.fromkeys(cfg.FIELDS, 0)
        training.update(calls=1, learned=1)
        cfg.write_json(self.args.cfg, cfg.seal(self.identity, rows, training))
        counters = dict.fromkeys(cfg.FIELDS, 0)
        counters.update(calls=2, misses=2, deny_decisions=2)
        self.args.report = self.root / "report.json"
        Path(self.args.state_dir).mkdir()
        for mode in ("monitor", "enforce"):
            self.args.mode = mode
            cfg.write_json(Path(self.args.state_dir) / "state.json",
                           {"provenance": self.identity, "clean": True})
            bpf = unittest.mock.Mock(prog_fd=123)
            bpf.counters.return_value = counters
            bpf.dump.return_value = rows
            with self.subTest(mode=mode), \
                    patch.object(cfg, "provenance", return_value=self.identity), \
                    patch.object(cfg, "module_topology", return_value=["owned"]), \
                    patch.object(cfg, "quiesce"), \
                    patch.object(cfg, "BPF", return_value=bpf) as backend, \
                    patch.object(cfg, "control"), \
                    patch.object(cfg, "digest", return_value="fixed"):
                cfg.run(self.args)
                report = json.loads(self.args.report.read_text())
                self.assertTrue(report["valid"])
                self.assertTrue(report["measurement_valid"])
                self.assertIsNone(report["coverage_complete_for_observed_callbacks"])
                self.assertIsNone(report["counters"])
                self.assertFalse(report["accounting_enabled"])
                self.assertTrue(report["workload_complete"])
                bpf.counters.assert_not_called()
                bpf.set_phase.assert_not_called()
                backend.assert_called_once_with(Path("unused/dynamic_monitor.o"))
                self.assertFalse(report["enforcement_active"])
                self.assertFalse(report["messages"])
                self.assertEqual(report["policy_behavior"], "silent-nonblocking-monitor")
                bpf.configure.assert_called_once_with(2 if mode == "observe" else 1, False)

    def test_counter_free_monitor_still_rejects_workload_failure_or_cfg_mutation(self):
        rows = [["0x1", "0x2", "0x3", 1]]
        training = {**dict.fromkeys(cfg.FIELDS, 0), "calls": 1, "learned": 1}
        cfg.write_json(self.args.cfg, cfg.seal(self.identity, rows, training))
        self.args.mode = "monitor"
        self.args.command = ["workload"]
        self.args.report = self.root / "report.json"
        Path(self.args.state_dir).mkdir()
        for mutation in (False, True):
            cfg.write_json(Path(self.args.state_dir) / "state.json",
                           {"provenance": self.identity, "clean": True})
            bpf = unittest.mock.Mock(prog_fd=123)
            bpf.dump.return_value = rows
            if mutation:
                bpf.dump.side_effect = [rows, []]
            with self.subTest(mutation=mutation), \
                    patch.object(cfg, "provenance", return_value=self.identity), \
                    patch.object(cfg, "module_topology", return_value=["owned"]), \
                    patch.object(cfg, "quiesce"), \
                    patch.object(cfg, "BPF", return_value=bpf), \
                    patch.object(cfg, "control"), \
                    patch.object(cfg, "digest", return_value="fixed"), \
                    patch.object(cfg.subprocess, "run",
                                 return_value=SimpleNamespace(returncode=0 if mutation else 1)):
                with self.assertRaisesRegex(ValueError if mutation else RuntimeError,
                                            "mutated learned CFG" if mutation else "workload failed"):
                    cfg.run(self.args)
                self.assertFalse(json.loads(self.args.report.read_text())["valid"])
                bpf.counters.assert_not_called()

    def test_same_boot_observe_uses_full_diagnostics_without_portable_audit(self):
        rows = [["0x1", "0x2", "0x3", 1]]
        training = dict.fromkeys(cfg.FIELDS, 0)
        training.update(calls=1, learned=1)
        cfg.write_json(self.args.cfg, cfg.seal(self.identity, rows, training))
        self.args.mode = "observe"
        self.args.report = self.root / "report.json"
        Path(self.args.state_dir).mkdir()
        cfg.write_json(Path(self.args.state_dir) / "state.json",
                       {"provenance": self.identity, "clean": True})
        counters = {**dict.fromkeys(cfg.FIELDS, 0), "calls": 2, "hits": 1,
                    "misses": 1, "deny_decisions": 1}
        miss_row = {"count": 1, "phase_counts": dict.fromkeys(cfg.PHASES, 0)}
        miss_row["phase_counts"][cfg.PHASES[0]] = 1
        bpf = unittest.mock.Mock(prog_fd=123)
        bpf.dump.side_effect = lambda fd=None, miss=False: [miss_row] if miss else rows
        bpf.counters.side_effect = lambda fd=None, index=0: (
            counters if index == 0 else dict.fromkeys(cfg.FIELDS, 0))
        with patch.object(cfg, "provenance", return_value=self.identity), \
                patch.object(cfg, "module_topology", return_value=["owned"]), \
                patch.object(cfg, "quiesce"), \
                patch.object(cfg, "BPF", return_value=bpf) as backend, \
                patch.object(cfg, "control"), \
                patch.object(cfg, "digest", return_value="fixed"), \
                patch.object(cfg, "validate_portable_audit") as audit:
            cfg.run(self.args)
        report = json.loads(self.args.report.read_text())
        backend.assert_called_once_with(Path("unused/dynamic_observe.o"))
        audit.assert_not_called()
        self.assertTrue(report["accounting_enabled"])
        self.assertTrue(report["measurement_valid"])
        self.assertFalse(report["coverage_complete_for_observed_callbacks"])
        self.assertEqual(report["counters"], counters)
        self.assertEqual(report["miss_edges"], [miss_row])
        self.assertEqual(len(report["exact_phase_counters"]), 4)

    def test_independent_learning_reuses_only_clean_same_module_patch_table(self):
        counters = dict.fromkeys(cfg.FIELDS, 0)
        counters.update(calls=1, learned=1)
        bpf = unittest.mock.Mock(prog_fd=123)
        bpf.counters.return_value = counters
        bpf.dump.return_value = [["0x1", "0x2", "0x3", 1]]
        with patch.object(cfg, "provenance", return_value=self.identity), \
                patch.object(cfg, "module_topology", return_value=["owned"]), \
                patch.object(cfg, "quiesce"), patch.object(cfg, "BPF", return_value=bpf) as create, \
                patch.object(cfg, "control") as control, \
                patch.object(cfg.subprocess, "run") as patcher:
            cfg.run(self.args)
            self.args.cfg = self.root / "second.json"
            self.args.reuse_clean_module = True
            cfg.run(self.args)
        self.assertEqual(create.call_count, 2)
        patcher.assert_called_once()
        self.assertEqual(sum(call.args[0] == cfg.ENABLE for call in control.call_args_list), 1)
        self.assertEqual(cfg.load_snapshot(self.args.cfg, self.identity), bpf.dump.return_value)

    def test_dirty_previous_module_session_cannot_be_reused(self):
        state = Path(self.args.state_dir)
        state.mkdir()
        cfg.write_json(state / "state.json", {"provenance": self.identity, "clean": False})
        self.args.reuse_clean_module = True
        with patch.object(cfg, "provenance", return_value=self.identity), \
                patch.object(cfg, "quiesce"), patch.object(cfg, "BPF") as create:
            with self.assertRaisesRegex(ValueError, "not clean"):
                cfg.run(self.args)
        create.assert_not_called()


class PortableTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(__file__).with_name(".dynamic-portable-test.json")
        self.addCleanup(lambda: self.path.unlink(missing_ok=True))
        self.identity = {
            "anchors": {"_text": "0x1000"}, "boot_id": "old", "cmdline": "ro nokaslr",
            "enforce_object_sha256": "enforce", "monitor_object_sha256": "monitor",
            "installed_kernel_sha256": "image",
            "instrumentation": {"callsite_set_sha256": "sites"}, "kernel_build_id": "kernel-id",
            "learn_object_sha256": "learn", "loaded_modules": [["ekcfi", "16384", "0x8000"]],
            "module_build_id": "module-id", "module_instance_inode": 1,
            "module_sha256": "module", "module_text": "0x8000", "patcher_sha256": "patcher",
            "release": "test", "system_map_sha256": "map", "vmlinux_sha256": "vmlinux",
        }
        self.current = copy.deepcopy(self.identity)
        self.current.update(boot_id="new", module_instance_inode=2, module_text="0x9000",
                            loaded_modules=[["ekcfi", "16384", "0x9000"]])
        self.rows = [["0x1001", "0x1002", "0x1003", 5],
                     ["0x1004", "0x1005", "0x8330", 4]]
        self.write()

    def write(self, rows=None, identity=None):
        rows = self.rows if rows is None else rows
        counters = dict.fromkeys(cfg.FIELDS, 0)
        counters.update(calls=sum(row[3] for row in rows), learned=len(rows))
        counters["existing"] = counters["calls"] - counters["learned"]
        cfg.write_json(self.path, cfg.seal(identity or self.identity, rows, counters))

    def portable(self, current=None, symbols=None):
        return cfg.portable_rows(self.path, current or self.current, 0x1000, 0x1000,
                                 {0x1002, 0x1005}, symbols or (0x1004, 0x1005, 0x330, 0x9330))

    def test_exact_core_reused_and_only_control_target_relocated(self):
        rows, changes, _ = self.portable()
        self.assertEqual(rows[0], self.rows[0])
        self.assertEqual(rows[1], ["0x1004", "0x1005", "0x9330", 4])
        self.assertEqual(len(changes), 1)
        with self.assertRaisesRegex(ValueError, "provenance"):
            cfg.load_snapshot(self.path, self.current)

    def test_function_section_offset_is_not_module_text_offset(self):
        data = bytearray(384)
        cfg.struct.pack_into("<Q", data, 40, 64)
        cfg.struct.pack_into("<HHH", data, 58, 64, 3, 1)
        names = b"\0.text.ekcfi_ioctl\0"
        data[320:320 + len(names)] = names
        cfg.struct.pack_into("<IIQQQQIIQQ", data, 128, 0, 3, 0, 0, 320, len(names), 0, 0, 1, 0)
        cfg.struct.pack_into("<IIQQQQIIQQ", data, 192, 1, 1, 6, 0, 0, 32, 0, 0, 16, 0)
        self.path.write_bytes(data)
        table = cfg.struct.pack("<IBBHQQ", 1, 2, 0, 2, 0x10, 8)
        with patch.object(cfg, "elf_section", side_effect=lambda path, name:
                          b"\0ekcfi_ioctl\0" if name == ".strtab" else table):
            self.assertEqual(cfg.elf_function_section(self.path, "ekcfi_ioctl"),
                             (".text.ekcfi_ioctl", 0x10, 8))
            cfg.struct.pack_into("<Q", data, 192 + 8, 2)  # Not executable.
            self.path.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "executable"):
                cfg.elf_function_section(self.path, "ekcfi_ioctl")

    def test_every_stable_provenance_field_and_unknown_field_refused(self):
        volatile = {"boot_id", "module_text", "module_instance_inode", "loaded_modules"}
        for field in set(self.identity) - volatile:
            changed = copy.deepcopy(self.current)
            changed[field] = "wrong"
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "provenance"):
                self.portable(changed)
        with self.assertRaisesRegex(ValueError, "schema"):
            self.portable({**self.current, "unrecognized_module": "ignored?"})

    def test_other_modules_or_wrong_control_symbol_refused(self):
        for modules in ([["unknown", "16384", "0x9000"]],
                        [["ekcfi", "16384", "0x9000"], ["configs", "100", "0xa000"]],
                        [["ekcfi", "16384", "0xa000"]]):
            with self.subTest(modules=modules), self.assertRaisesRegex(ValueError, "module"):
                self.portable({**self.current, "loaded_modules": modules})
        with self.assertRaisesRegex(ValueError, "symbol offset"):
            self.portable(symbols=(0x1004, 0x1005, 0x330, 0x9331))

    def test_unknown_module_target_parent_caller_and_noncanonical_site_refused(self):
        for index, value in ((0, "0x8001"), (1, "0x8002"), (2, "0x8331"), (1, "0x1006")):
            rows = copy.deepcopy(self.rows)
            rows[1][index] = value
            self.write(rows)
            with self.subTest(index=index, value=value), self.assertRaises(ValueError):
                self.portable()
        self.write([self.rows[0]])
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.portable()

    def test_portable_output_never_becomes_enforceable_or_unionable(self):
        value = cfg.seal(self.current, self.rows,
                         json.loads(self.path.read_text())["payload"]["training_counters"])
        value["payload"]["usage"] = "verified-observe-only"
        value["sha256"] = cfg.hashlib.sha256(cfg.canonical(value["payload"])).hexdigest()
        cfg.write_json(self.path, value)
        with self.assertRaisesRegex(ValueError, "OBSERVE-only"):
            cfg.load_snapshot(self.path, self.current)
        self.assertEqual(cfg.load_snapshot(self.path, self.current, True), self.rows)
        with self.assertRaisesRegex(ValueError, "OBSERVE-only"):
            cfg.union_snapshots([self.path, self.path], self.path.with_suffix(".union"))

    def test_cli_portable_permission_cannot_enable_enforcement(self):
        common = [part for field in ("vmlinux", "system-map", "module", "patcher",
                                     "build-dir", "cfg", "state-dir")
                  for part in ("--" + field, "unused")]
        for extra in (["--portable-audit", "audit"], ["--allow-verified-reboot"],
                      ["--initialize-observe"]):
            with self.subTest(extra=extra), patch.object(cfg.sys, "argv",
                    ["dynamic_cfg.py", "enforce", *common, *extra]), \
                    patch.object(cfg.sys, "stderr", io.StringIO()), \
                    patch.object(cfg, "provenance") as provenance:
                with self.assertRaises(SystemExit) as error:
                    cfg.main()
                self.assertEqual(error.exception.code, 2)
                provenance.assert_not_called()

    def test_strict_same_boot_observe_accepts_full_workload_margins_not_enforce(self):
        common = [part for field in ("vmlinux", "system-map", "module", "patcher",
                                     "build-dir", "cfg", "state-dir")
                  for part in ("--" + field, "unused")]
        for mode in ("observe", "enforce"):
            with self.subTest(mode=mode), patch.object(cfg.sys, "argv",
                    ["dynamic_cfg.py", mode, *common, "--seconds", "0",
                     "--estimated-workload-seconds", "10", "--", "true"]), \
                    patch.object(cfg.sys, "stderr", io.StringIO()), \
                    patch.object(cfg, "run") as run:
                if mode == "observe":
                    self.assertEqual(cfg.main(), 0)
                    self.assertIsNone(run.call_args.args[0].portable_audit)
                    self.assertEqual(run.call_args.args[0].command, ["true"])
                else:
                    with self.assertRaises(SystemExit):
                        cfg.main()
                    run.assert_not_called()

    def test_audit_rejects_wrong_object_hash_or_config_and_disabled_module_guard(self):
        audit = {"operation": "verified-reboot-observe-only", "derived_file_sha256": "cfg",
                 "current_provenance": self.current, "observe_object_sha256": "object",
                 "config_sha256": "config"}
        args = SimpleNamespace(mode="observe", portable_audit="audit", cfg="cfg", build_dir="build")
        def read(path):
            return json.dumps(audit) if str(path) == "audit" else "1"
        def digest(path):
            return "cfg" if str(path) == "cfg" else (
                "object" if str(path).endswith(".o") else "config")
        with patch.object(cfg.Path, "read_text", autospec=True, side_effect=read), \
                patch.object(cfg, "digest", side_effect=digest):
            cfg.validate_portable_audit(args, self.current)
            for field in ("observe_object_sha256", "config_sha256"):
                old = audit[field]
                audit[field] = "wrong"
                with self.subTest(field=field), self.assertRaisesRegex(ValueError, "mismatch"):
                    cfg.validate_portable_audit(args, self.current)
                audit[field] = old
        with patch.object(cfg.Path, "read_text", autospec=True,
                          side_effect=lambda path: json.dumps(audit) if str(path) == "audit" else "0"), \
                patch.object(cfg, "digest", side_effect=digest):
            with self.assertRaisesRegex(ValueError, "mismatch"):
                cfg.validate_portable_audit(args, self.current)

    def test_portable_rows_accepts_symbol_bounds_and_rejects_outside_bounds(self):
        rows, changes, _ = self.portable(symbols=((0x1000, 0x1008), (0x1004, 0x1008), 0x330, 0x9330))
        self.assertEqual(rows[1], ["0x1004", "0x1005", "0x9330", 4])
        self.assertEqual(len(changes), 1)
        with self.assertRaisesRegex(ValueError, "outside-text"):
            self.portable(symbols=((0x1005, 0x1008), (0x1004, 0x1008), 0x330, 0x9330))
        table = cfg.struct.pack("<IBBHQQ", 1, 2, 0, 1, 0x1000, 0x40)
        with patch.object(cfg, "elf_section", side_effect=lambda path, name:
                          b"\0__x64_sys_ioctl\0" if name == ".strtab" else table):
            self.assertEqual(cfg.elf_function_range(self.path, "__x64_sys_ioctl"), (0x1000, 0x1040))

    def test_portable_monitor_snapshot_and_audit_separation(self):
        value = cfg.seal(self.current, self.rows,
                         json.loads(self.path.read_text())["payload"]["training_counters"])
        value["payload"]["usage"] = "verified-monitor-only"
        value["sha256"] = cfg.hashlib.sha256(cfg.canonical(value["payload"])).hexdigest()
        cfg.write_json(self.path, value)
        with self.assertRaisesRegex(ValueError, "MONITOR-only"):
            cfg.load_snapshot(self.path, self.current)
        with self.assertRaisesRegex(ValueError, "MONITOR-only"):
            cfg.load_snapshot(self.path, self.current, allow_observe_only=True)
        with self.assertRaisesRegex(ValueError, "MONITOR-only"):
            cfg.union_snapshots([self.path, self.path], self.path.with_suffix(".union"))
        self.assertEqual(cfg.load_snapshot(self.path, self.current, allow_monitor_only=True), self.rows)

        audit = {"operation": "verified-reboot-monitor-only", "derived_file_sha256": "cfg",
                 "current_provenance": self.current, "monitor_object_sha256": "mon",
                 "config_sha256": "config"}
        def read(path):
            return json.dumps(audit) if str(path) == "audit" else "1"
        def digest(path):
            return "cfg" if str(path) == "cfg" else (
                "mon" if str(path).endswith("dynamic_monitor.o") else "config")
        with patch.object(cfg.Path, "read_text", autospec=True, side_effect=read), \
                patch.object(cfg, "digest", side_effect=digest):
            self.assertEqual(cfg.validate_portable_audit(
                SimpleNamespace(mode="monitor", portable_audit="audit", cfg="cfg", build_dir="build"),
                self.current), "monitor")
            self.assertEqual(cfg.validate_portable_audit(
                SimpleNamespace(mode="verify", portable_audit="audit", cfg="cfg", build_dir="build"),
                self.current), "monitor")
            with self.assertRaisesRegex(ValueError, "mismatch"):
                cfg.validate_portable_audit(
                    SimpleNamespace(mode="observe", portable_audit="audit", cfg="cfg", build_dir="build"),
                    self.current)

    def test_cli_portable_monitor_allowed_and_enforce_still_refused(self):
        common = [part for field in ("vmlinux", "system-map", "module", "patcher",
                                     "build-dir", "cfg", "state-dir")
                  for part in ("--" + field, "unused")]
        with patch.object(cfg.sys, "argv",
                          ["dynamic_cfg.py", "monitor", *common, "--portable-audit", "audit",
                           "--initialize-monitor", "--seconds", "0"]), \
                patch.object(cfg, "run") as run:
            self.assertEqual(cfg.main(), 0)
            self.assertTrue(run.call_args.args[0].initialize_monitor)
            self.assertEqual(run.call_args.args[0].portable_audit, "audit")
        for argv in (
            ["dynamic_cfg.py", "monitor", *common, "--initialize-monitor"],
            ["dynamic_cfg.py", "enforce", *common, "--initialize-monitor"],
            ["dynamic_cfg.py", "prepare-monitor", *common, "--allow-verified-reboot"],
        ):
            with self.subTest(argv=argv), patch.object(cfg.sys, "argv", argv), \
                    patch.object(cfg.sys, "stderr", io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    cfg.main()
                self.assertEqual(error.exception.code, 2)

    def test_portable_monitor_run_locked_initializes_and_freezes_without_accounting(self):
        state_dir = self.path.with_name(".dynamic-portable-state")
        state_dir.mkdir(exist_ok=True)
        self.addCleanup(lambda: [p.unlink() for p in state_dir.iterdir()] or state_dir.rmdir())
        value = cfg.seal(self.current, self.rows,
                         json.loads(self.path.read_text())["payload"]["training_counters"])
        value["payload"]["usage"] = "verified-monitor-only"
        value["sha256"] = cfg.hashlib.sha256(cfg.canonical(value["payload"])).hexdigest()
        cfg.write_json(self.path, value)
        report_path = state_dir / "monitor.json"
        audit_path = state_dir / "audit.json"
        audit_path.write_text("{}\n")
        fake_bpf = unittest.mock.Mock(prog_fd=123)
        fake_bpf.dump.return_value = self.rows
        args = SimpleNamespace(
            mode="monitor", cfg=str(self.path), build_dir="build", patcher="patcher",
            vmlinux="vmlinux", seconds=0, report=str(report_path), command=[],
            estimated_workload_seconds=None, phase_log=None, reuse_clean_module=False,
            portable_audit=str(audit_path), initialize_observe=False, initialize_monitor=True)
        with patch.object(cfg, "provenance", return_value=self.current), \
                patch.object(cfg, "quiesce"), \
                patch.object(cfg, "validate_portable_audit", return_value="monitor"), \
                patch.object(cfg, "BPF", return_value=fake_bpf) as bpf_cls, \
                patch.object(cfg, "control") as ctrl, \
                patch.object(cfg, "module_topology", return_value=self.current["loaded_modules"]), \
                patch.object(cfg.subprocess, "run") as subproc, \
                patch.object(cfg.sys, "stdout", io.StringIO()):
            cfg.run_locked(args, state_dir)
        self.assertTrue(str(bpf_cls.call_args.args[0]).endswith("dynamic_monitor.o"))
        subproc.assert_called_once_with(["patcher", "-m", "trace", "-v", "vmlinux"], check=True)
        self.assertEqual([c.args[0] for c in ctrl.call_args_list], [cfg.ATTACH, cfg.DISABLE, cfg.DETACH])
        fake_bpf.counters.assert_not_called()
        res = json.loads(report_path.read_text())
        self.assertTrue(res["valid"])
        self.assertTrue(res["measurement_valid"])
        self.assertFalse(res["accounting_enabled"])
        self.assertIsNone(res["counters"])
        self.assertTrue(res["portable_monitor"])
        self.assertEqual(res["frozen_before"], res["frozen_after"])


if __name__ == "__main__":
    unittest.main()
