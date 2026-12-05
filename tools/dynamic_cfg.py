#!/usr/bin/env python3
"""Opt-in dynamic eKCFI policy controller; no tracing-output parsing."""

import argparse
import ctypes as C
import errno
import fcntl
import hashlib
import json
import mmap
import math
import os
from pathlib import Path
import struct
import signal
import subprocess
import sys
import time

CAPACITY = 262144
FIELDS = ("calls", "stack_errors", "existing", "learned", "update_errors",
          "hits", "misses", "deny_decisions")
SCHEMA = "ekcfi-dynamic-callsite-v1"
ATTACH, DETACH, ENABLE, DISABLE = 1317, 1318, 1315, 1319
PHASES = ("lifecycle", "idle-pre", "workload", "idle-post")


class Edge(C.Structure):
    _fields_ = [(x, C.c_uint64) for x in ("parent", "caller", "callee")]

class Miss(C.Structure):
    _fields_ = [("count", C.c_uint64), ("phase_counts", C.c_uint64 * 4),
                ("first_pid_tgid", C.c_uint64), ("first_ns", C.c_uint64),
                ("comm", C.c_char * 16)]


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def write_json(path, value):
    # No partial CFG can be mistaken for a successful snapshot.
    path = Path(path)
    partial = path.with_name(path.name + ".partial")
    with partial.open("x") as f:
        json.dump(value, f, indent=2, sort_keys=True)
        f.write("\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(partial, path)


def elf_section_info(path, name):
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        if data[:6] != b"\x7fELF\x02\x01":
            raise ValueError("requires ELF64 little-endian: " + str(path))
        shoff = struct.unpack_from("<Q", data, 40)[0]
        entsize, count, names_index = struct.unpack_from("<HHH", data, 58)
        if not count or names_index >= count or entsize != 64:
            raise ValueError("unsupported ELF section table")
        names_header = struct.unpack_from("<IIQQQQIIQQ", data, shoff + names_index * entsize)
        names = data[names_header[4]:names_header[4] + names_header[5]]
        for i in range(count):
            header = struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * entsize)
            end = names.find(b"\0", header[0])
            if names[header[0]:end].decode() == name:
                return header[3], bytes(data[header[4]:header[4] + header[5]])
    raise ValueError("missing ELF section " + name)


def elf_section(path, name):
    return elf_section_info(path, name)[1]


def elf_function_section(path, symbol):
    """ET_REL function values are section-relative, not module-.text-relative."""
    strings = elf_section(path, ".strtab")
    matches = []
    for start in range(0, len(table := elf_section(path, ".symtab")), 24):
        name, info, _, section, value, size = struct.unpack_from("<IBBHQQ", table, start)
        if strings[name:strings.find(b"\0", name)].decode() == symbol and info & 15 == 2:
            matches.append((section, value, size))
    if len(matches) != 1:
        raise ValueError("no unique ELF function " + symbol)
    section, value, size = matches[0]
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        shoff = struct.unpack_from("<Q", data, 40)[0]
        entsize, count, names_index = struct.unpack_from("<HHH", data, 58)
        if entsize != 64 or section >= count:
            raise ValueError("unsupported function section table")
        header = struct.unpack_from("<IIQQQQIIQQ", data, shoff + section * entsize)
        names_header = struct.unpack_from("<IIQQQQIIQQ", data, shoff + names_index * entsize)
        names = data[names_header[4]:names_header[4] + names_header[5]]
        section_name = names[header[0]:names.find(b"\0", header[0])].decode()
        if header[1] != 1 or not header[2] & 4 or not 0 < size <= header[5] - value:
            raise ValueError("function not in a bounded executable PROGBITS section")
    return section_name, value, size


def elf_function_range(path, symbol):
    """Return [start, end) virtual address bounds for a unique ELF function."""
    strings = elf_section(path, ".strtab")
    matches = []
    for start in range(0, len(table := elf_section(path, ".symtab")), 24):
        name, info, _, _, value, size = struct.unpack_from("<IBBHQQ", table, start)
        if strings[name:strings.find(b"\0", name)].decode() == symbol and info & 15 == 2:
            matches.append((value, value + size))
    if len(matches) != 1 or matches[0][1] <= matches[0][0]:
        raise ValueError("no unique bounded ELF function " + symbol)
    return matches[0]


def instrumentation(path):
    base, text = elf_section_info(path, ".text")
    blob = elf_section(path, ".kcfi_callsite_hashes")
    if not blob or len(blob) % 12:
        raise ValueError("missing/truncated canonical callsite sideband")
    sites = {address for address, _ in struct.iter_unpack("<QI", blob)}
    wanted = {site for site in sites if base <= site < base + len(text)}
    scanned, start = set(), 0
    while True:
        start = text.find(bytes.fromhex("0f1f440008"), start)
        if start < 0:
            break
        # Match the unchanged legacy patcher's bounds and blacklist exactly.
        if start + 5 < len(text) and base + start != 0xffffffff81f01a2e:
            scanned.add(base + start + 5)
        start += 1
    if not wanted or scanned != wanted:
        raise ValueError("legacy patcher does not cover exactly canonical .text callsites: "
                         f"missing={len(wanted - scanned)} extra={len(scanned - wanted)}")
    return {
        "text_instrumented_callsites": len(wanted),
        "outside_text_not_patched": len(sites - wanted),
        "callsite_set_sha256": hashlib.sha256(canonical(sorted(wanted))).hexdigest(),
        "callback_scope": "nonrecursive in_task && current->pid != 0; no IRQ/NMI/PID0 coverage",
    }


def build_id(notes):
    offset = 0
    while offset + 12 <= len(notes):
        namesz, descsz, kind = struct.unpack_from("<III", notes, offset)
        offset += 12
        name = notes[offset:offset + namesz]
        offset += (namesz + 3) & ~3
        desc = notes[offset:offset + descsz]
        offset += (descsz + 3) & ~3
        if offset > len(notes):
            raise ValueError("truncated ELF note")
        if name == b"GNU\0" and kind == 3:
            return desc.hex()
    raise ValueError("GNU build ID missing")


def provenance(args):
    kernel_id = build_id(elf_section(args.vmlinux, ".notes"))
    if kernel_id != build_id(Path("/sys/kernel/notes").read_bytes()):
        raise ValueError("vmlinux does not match running kernel build ID")
    module_id = build_id(elf_section(args.module, ".note.gnu.build-id"))
    if module_id != build_id(Path("/sys/module/ekcfi/notes/.note.gnu.build-id").read_bytes()):
        raise ValueError("module file does not match loaded eKCFI build ID")
    anchors = ("_text", "_stext", "_etext", "text_poke_queue", "text_poke_finish", "text_mutex")
    expected, live = {}, {}
    for path, result in ((args.system_map, expected), ("/proc/kallsyms", live)):
        for line in Path(path).read_text().splitlines():
            parts = line.split()
            if len(parts) == 3 and parts[2] in anchors:
                result[parts[2]] = int(parts[0], 16)
    if set(expected) != set(anchors) or expected != live or not all(live.values()):
        raise ValueError("System.map/live kernel address anchors differ or are hidden")
    cmdline = Path("/proc/cmdline").read_text().strip()
    if "nokaslr" not in cmdline.split():
        raise ValueError("this initial implementation requires nokaslr")
    return {
        "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "release": os.uname().release, "cmdline": cmdline,
        "kernel_build_id": kernel_id, "module_build_id": module_id,
        "module_text": Path("/sys/module/ekcfi/sections/.text").read_text().strip(),
        "module_instance_inode": Path("/sys/module/ekcfi").stat().st_ino,
        "loaded_modules": module_topology(),
        "anchors": {k: hex(v) for k, v in expected.items()},
        "vmlinux_sha256": digest(args.vmlinux),
        "system_map_sha256": digest(args.system_map),
        "module_sha256": digest(args.module),
        "installed_kernel_sha256": digest("/boot/vmlinuz-" + os.uname().release),
        "patcher_sha256": digest(args.patcher),
        "learn_object_sha256": digest(Path(args.build_dir) / "dynamic_learn.o"),
        "enforce_object_sha256": digest(Path(args.build_dir) / "dynamic_enforce.o"),
        "monitor_object_sha256": digest(Path(args.build_dir) / "dynamic_monitor.o"),
        "instrumentation": instrumentation(args.vmlinux),
    }


def module_topology():
    return sorted([[parts[0], parts[1], parts[5]] for line in
                   Path("/proc/modules").read_text().splitlines()
                   if len(parts := line.split()) >= 6])


def seal(provenance_value, rows, counters):
    payload = {"schema": SCHEMA, "capacity": CAPACITY, "provenance": provenance_value,
               "edges": rows, "training_counters": counters}
    return {"payload": payload, "sha256": hashlib.sha256(canonical(payload)).hexdigest()}


def validate_training(rows, counters):
    if set(counters) != set(FIELDS) or any(type(v) is not int or v < 0 for v in counters.values()):
        raise ValueError("invalid counter schema")
    if counters["stack_errors"] or counters["update_errors"]:
        raise ValueError("training capture/map errors: " + json.dumps(counters, sort_keys=True))
    if not rows or not counters["calls"]:
        raise ValueError("training produced no eligible instrumented calls")
    if counters["calls"] != counters["existing"] + counters["learned"]:
        raise ValueError("training accounting mismatch")
    if len(rows) != counters["learned"] or sum(r[3] for r in rows) != counters["calls"]:
        raise ValueError("edge snapshot/accounting mismatch (concurrent or incomplete export)")
    if any(counters[x] for x in ("hits", "misses", "deny_decisions")):
        raise ValueError("fixed-monitor counters present during learning")


PORTABLE_SPECS = {
    "observe": ("verified-observe-only", "verified-reboot-observe-only",
                "observe_object_sha256", "dynamic_observe.o"),
    "monitor": ("verified-monitor-only", "verified-reboot-monitor-only",
                "monitor_object_sha256", "dynamic_monitor.o"),
}


def load_snapshot(path, current, allow_observe_only=False, allow_monitor_only=False):
    value = json.loads(Path(path).read_text())
    payload = value["payload"]
    if hashlib.sha256(canonical(payload)).hexdigest() != value["sha256"]:
        raise ValueError("CFG checksum mismatch")
    if payload["schema"] != SCHEMA or payload["capacity"] != CAPACITY:
        raise ValueError("CFG schema/capacity mismatch")
    if "usage" in payload:
        usage = payload["usage"]
        if usage == "verified-observe-only":
            if not allow_observe_only:
                raise ValueError("portable snapshot is OBSERVE-only; never enforce or merge")
        elif usage == "verified-monitor-only":
            if not allow_monitor_only:
                raise ValueError("portable snapshot is MONITOR-only; never enforce or merge")
        else:
            raise ValueError("portable snapshot is OBSERVE-only; never enforce or merge")
    if payload["provenance"] != current:
        raise ValueError("CFG kernel/build/boot/module provenance mismatch; retrain")
    rows = payload["edges"]
    if not 0 < len(rows) <= CAPACITY:
        raise ValueError("CFG exceeds bounded map or is empty")
    keys = set()
    for row in rows:
        if not isinstance(row, list) or len(row) != 4:
            raise ValueError("invalid edge record")
        addresses = []
        for field in row[:3]:
            if not isinstance(field, str) or not field.startswith("0x"):
                raise ValueError("edge addresses must be hexadecimal strings")
            address = int(field, 16)
            if not 0 < address < 1 << 64:
                raise ValueError("invalid 64-bit edge identity")
            addresses.append(address)
        key = tuple(addresses)
        if key in keys or type(row[3]) is not int or not 0 < row[3] < 1 << 64:
            raise ValueError("duplicate edge or invalid observation count")
        keys.add(key)
    validate_training(rows, payload["training_counters"])
    return rows


def union_snapshots(paths, output, report=None):
    """Merge only complete snapshots with exactly the same live identity."""
    if len(paths) < 2:
        raise ValueError("union requires at least two snapshots")
    if Path(output).exists():
        raise ValueError("union requires a new CFG output path")
    current = json.loads(Path(paths[0]).read_text())["payload"]["provenance"]
    merged, sources = {}, []
    for path in paths:
        rows = load_snapshot(path, current)
        for parent, caller, callee, count in rows:
            key = tuple(int(x, 16) for x in (parent, caller, callee))
            total = merged.get(key, 0) + count
            if total >= 1 << 64:
                raise ValueError("union observation count overflows uint64")
            merged[key] = total
        if len(merged) > CAPACITY:
            raise ValueError("union exceeds bounded map capacity")
        sources.append({"path": str(path), "file_sha256": digest(path),
                        "unique_edges": len(rows), "calls": sum(row[3] for row in rows)})
    rows = sorted([[*(hex(x) for x in key), count] for key, count in merged.items()])
    counters = dict.fromkeys(FIELDS, 0)
    counters.update(calls=sum(row[3] for row in rows), learned=len(rows))
    counters["existing"] = counters["calls"] - counters["learned"]
    validate_training(rows, counters)
    write_json(output, seal(current, rows, counters))
    result = {"sources": sources, "unique_edges": len(rows),
              "overlapping_rows": sum(source["unique_edges"] for source in sources) - len(rows),
              "aggregated_observations": counters["calls"], "provenance": current,
              "output_file_sha256": digest(output),
              "accounting": "synthetic union totals, not a single live training run"}
    if report:
        write_json(report, result)
    return result


def portable_rows(path, current, text_start, text_size, callsites, control_symbols):
    """Only the single known module-control target may move; never exempt it."""
    original = json.loads(Path(path).read_text())["payload"]["provenance"]
    rows = load_snapshot(path, original)
    volatile = {"boot_id", "module_text", "module_instance_inode", "loaded_modules"}
    required = {"anchors", "boot_id", "cmdline", "enforce_object_sha256", "monitor_object_sha256",
                "installed_kernel_sha256", "instrumentation", "kernel_build_id",
                "learn_object_sha256", "loaded_modules", "module_build_id",
                "module_instance_inode", "module_sha256", "module_text", "patcher_sha256",
                "release", "system_map_sha256", "vmlinux_sha256"}
    if set(original) != required or set(current) != required:
        raise ValueError("unsupported portable provenance schema")
    for field in sorted(required - volatile):
        if original[field] != current[field]:
            raise ValueError("portable exact-image provenance mismatch: " + field)
    if "nokaslr" not in original["cmdline"].split() or "nokaslr" not in current["cmdline"].split():
        raise ValueError("portable replay requires nokaslr")
    for identity in (original, current):
        modules = identity["loaded_modules"]
        if (len(modules) != 1 or len(modules[0]) != 3 or modules[0][0] != "ekcfi" or
                int(modules[0][2], 16) != int(identity["module_text"], 16)):
            raise ValueError("portable replay permits only the exact ekcfi module")
    if original["loaded_modules"][0][1] != current["loaded_modules"][0][1]:
        raise ValueError("module size changed")
    parent, caller, offset, live_ioctl = control_symbols
    expected_old = int(original["module_text"], 16) + offset
    expected_new = int(current["module_text"], 16) + offset
    if live_ioctl != expected_new:
        raise ValueError("live ekcfi_ioctl does not match exact module symbol offset")

    def match_addr(value, spec):
        if isinstance(spec, tuple):
            return spec[0] <= value < spec[1]
        return value == spec

    changes, transformed = [], []
    for row in rows:
        p, c, target = (int(x, 16) for x in row[:3])
        in_text = lambda address: text_start <= address < text_start + text_size
        if not in_text(p) or not in_text(c) or c not in callsites:
            raise ValueError("parent/caller outside immutable instrumented kernel text")
        if not in_text(target):
            if not (match_addr(p, parent) and match_addr(c, caller) and target == expected_old):
                raise ValueError("unknown module/outside-text edge refused")
            changes.append({"original": row[:3], "derived": [hex(p), hex(c), hex(expected_new)],
                            "observations": row[3], "symbol": "ekcfi_ioctl+0x0"})
            row = [hex(p), hex(c), hex(expected_new), row[3]]
        transformed.append(row)
    if len(changes) != 1:
        raise ValueError("expected exactly one narrowly matched ekcfi control edge")
    return sorted(transformed), changes, original


def prepare_portable(args, target_mode):
    if target_mode not in PORTABLE_SPECS:
        raise ValueError("unsupported portable mode: " + str(target_mode))
    if not args.allow_verified_reboot:
        raise ValueError("portable operation requires explicit --allow-verified-reboot")
    if Path(args.cfg).exists() or Path(args.report).exists():
        raise ValueError("portable operation requires new CFG and audit output paths")
    usage, operation, obj_key, obj_name = PORTABLE_SPECS[target_mode]
    current = provenance(args)
    config_paths = (args.kernel_config, "/boot/config-" + os.uname().release)
    if any(digest(path) != args.expected_config_sha256 for path in config_paths):
        raise ValueError("exact kernel build config checksum mismatch")
    if Path("/proc/sys/kernel/modules_disabled").read_text().strip() != "1":
        raise ValueError("portable replay requires modules_disabled=1 after owned ekcfi load")
    symbols = {}
    for line in Path(args.system_map).read_text().splitlines():
        parts = line.split()
        if len(parts) == 3:
            symbols[parts[2]] = int(parts[0], 16)
    section, value, size = elf_function_section(args.module, "ekcfi_ioctl")
    section_base = int(Path("/sys/module/ekcfi/sections", section).read_text().strip(), 16)
    live = [int(parts[0], 16) for line in Path("/proc/kallsyms").read_text().splitlines()
            if len(parts := line.split()) == 4 and parts[2:] == ["ekcfi_ioctl", "[ekcfi]"]]
    if len(live) != 1 or not live[0]:
        raise ValueError("no visible unique live ekcfi_ioctl")
    module_base = int(current["module_text"], 16)
    if (section_base + value != live[0] or section_base < module_base or
            live[0] + size > module_base + int(current["loaded_modules"][0][1])):
        raise ValueError("live module function/section layout mismatch")
    module_offset = live[0] - module_base
    base, text = elf_section_info(args.vmlinux, ".text")
    sites = {address for address, _ in struct.iter_unpack(
        "<QI", elf_section(args.vmlinux, ".kcfi_callsite_hashes"))}
    sys_ioctl_range = elf_function_range(args.vmlinux, "__x64_sys_ioctl")
    proc_ioctl_range = elf_function_range(args.vmlinux, "proc_reg_unlocked_ioctl")
    if (sys_ioctl_range[0] != symbols["__x64_sys_ioctl"] or
            proc_ioctl_range[0] != symbols["proc_reg_unlocked_ioctl"]):
        raise ValueError("vmlinux/System.map ioctl symbol mismatch")
    rows, changes, original = portable_rows(
        args.source_cfg, current, base, len(text), sites,
        (sys_ioctl_range, proc_ioctl_range, module_offset, live[0]))
    counters = json.loads(Path(args.source_cfg).read_text())["payload"]["training_counters"]
    derived = seal(current, rows, counters)
    derived["payload"]["usage"] = usage
    derived["sha256"] = hashlib.sha256(canonical(derived["payload"])).hexdigest()
    write_json(args.cfg, derived)
    load_snapshot(args.cfg, current,
                  allow_observe_only=(target_mode == "observe"),
                  allow_monitor_only=(target_mode == "monitor"))
    write_json(args.report, {
        "operation": operation, "source": str(args.source_cfg),
        "source_file_sha256": digest(args.source_cfg), "derived_file_sha256": digest(args.cfg),
        "source_provenance": original, "current_provenance": current,
        "config_sha256": args.expected_config_sha256, "modules_disabled": True,
        obj_key: digest(Path(args.build_dir) / obj_name),
        "module_function": {"symbol": "ekcfi_ioctl", "elf_section": section,
                            "elf_section_offset": hex(value), "size": size,
                            "live_section_base": hex(section_base), "live_symbol": hex(live[0]),
                            "module_relative_offset": hex(module_offset)},
        "unique_edges": len(rows), "control_edge": changes,
        "unchanged_core_edges": len(rows) - 1, "learned_or_exempted_edges": 0,
    })


def prepare_observe(args):
    prepare_portable(args, "observe")


def prepare_monitor(args):
    prepare_portable(args, "monitor")


def validate_portable_audit(args, current):
    audit = json.loads(Path(args.portable_audit).read_text())
    op = audit.get("operation")
    if args.mode == "observe":
        expected_mode = "observe"
    elif args.mode == "monitor":
        expected_mode = "monitor"
    elif args.mode == "verify":
        expected_mode = "monitor" if op == "verified-reboot-monitor-only" else "observe"
    else:
        raise ValueError("portable audit is OBSERVE/MONITOR/verify-only")
    _, operation, obj_key, obj_name = PORTABLE_SPECS[expected_mode]
    if (op != operation or
            audit.get("derived_file_sha256") != digest(args.cfg) or
            audit.get("current_provenance") != current or
            audit.get(obj_key) != digest(Path(args.build_dir) / obj_name) or
            digest("/boot/config-" + os.uname().release) != audit.get("config_sha256") or
            Path("/proc/sys/kernel/modules_disabled").read_text().strip() != "1"):
        raise ValueError("portable " + expected_mode.upper() + " audit/config/module/object mismatch")
    return expected_mode


class BPF:
    def __init__(self, path):
        self.lib = C.CDLL("libbpf.so.1", use_errno=True)
        signatures = {
            "bpf_object__open_file": (C.c_void_p, [C.c_char_p, C.c_void_p]),
            "libbpf_get_error": (C.c_long, [C.c_void_p]),
            "bpf_object__load": (C.c_int, [C.c_void_p]),
            "bpf_object__close": (None, [C.c_void_p]),
            "bpf_object__find_map_fd_by_name": (C.c_int, [C.c_void_p, C.c_char_p]),
            "bpf_object__find_program_by_name": (C.c_void_p, [C.c_void_p, C.c_char_p]),
            "bpf_program__fd": (C.c_int, [C.c_void_p]),
            "bpf_map_lookup_elem": (C.c_int, [C.c_int, C.c_void_p, C.c_void_p]),
            "bpf_map_update_elem": (C.c_int, [C.c_int, C.c_void_p, C.c_void_p, C.c_uint64]),
            "bpf_map_get_next_key": (C.c_int, [C.c_int, C.c_void_p, C.c_void_p]),
            "bpf_map_freeze": (C.c_int, [C.c_int]),
            "libbpf_num_possible_cpus": (C.c_int, []),
        }
        for name, (ret, params) in signatures.items():
            fn = getattr(self.lib, name)
            fn.restype, fn.argtypes = ret, params
        self.obj = self.lib.bpf_object__open_file(os.fsencode(path), None)
        err = self.lib.libbpf_get_error(self.obj)
        if err or not self.obj:
            self.obj = None
            raise OSError(abs(err) or errno.EINVAL, "open BPF object")
        try:
            self.check(self.lib.bpf_object__load(self.obj), "load BPF object")
            self.edges = self.map("edges")
            self.config = self.lib.bpf_object__find_map_fd_by_name(self.obj, b"config")
            self.stats = self.lib.bpf_object__find_map_fd_by_name(self.obj, b"stats")
            self.accounting_enabled = self.stats >= 0
            program = self.lib.bpf_object__find_program_by_name(self.obj, b"dynamic_check")
            if not program:
                raise ValueError("missing dynamic_check")
            self.prog_fd = self.lib.bpf_program__fd(program)
            self.cpus = self.lib.libbpf_num_possible_cpus()
            if self.cpus <= 0 or self.prog_fd < 0:
                raise ValueError("invalid BPF program/CPU topology")
        except BaseException:
            self.close()
            raise

    @staticmethod
    def check(ret, label):
        if ret < 0:
            raise OSError(C.get_errno() or -ret, label)

    def map(self, name):
        fd = self.lib.bpf_object__find_map_fd_by_name(self.obj, name.encode())
        self.check(fd, "find map " + name)
        return fd

    def update(self, fd, key, value):
        self.check(self.lib.bpf_map_update_elem(fd, C.byref(key), C.byref(value), 1),
                   "insert map entry (BPF_NOEXIST)")

    def configure(self, mode, messages):
        if not self.accounting_enabled:
            if mode != 1 or self.config >= 0:
                raise ValueError("counter-free monitor requires the production object")
            return
        if mode == 1:
            raise ValueError("monitor object must not contain accounting maps")
        key, value = C.c_uint32(0), (C.c_uint32 * 2)(mode, messages)
        self.check(self.lib.bpf_map_update_elem(self.config, C.byref(key), value, 0), "configure")
        self.freeze(self.config)

    def freeze(self, fd):
        self.check(self.lib.bpf_map_freeze(fd), "freeze map")

    def counters(self, fd=None, index=0):
        key, values = C.c_uint32(index), (C.c_uint64 * (len(FIELDS) * self.cpus))()
        self.check(self.lib.bpf_map_lookup_elem(self.stats if fd is None else fd,
                                              C.byref(key), values), "read counters")
        return {name: sum(values[i + cpu * len(FIELDS)] for cpu in range(self.cpus))
                for i, name in enumerate(FIELDS)}

    def set_phase(self, name):
        key, value = C.c_uint32(0), C.c_uint32(PHASES.index(name))
        self.check(self.lib.bpf_map_update_elem(self.map("phase"), C.byref(key), C.byref(value), 0),
                   "set observe phase")

    def dump(self, fd=None, miss=False):
        fd = self.edges if fd is None else fd
        rows, seen, previous = [], set(), None
        while True:
            key = Edge()
            ret = self.lib.bpf_map_get_next_key(fd, C.byref(previous) if previous else None,
                                               C.byref(key))
            if ret < 0:
                if C.get_errno() == errno.ENOENT:
                    break
                self.check(ret, "iterate edges")
            identity = (key.parent, key.caller, key.callee)
            if identity in seen or len(rows) >= CAPACITY:
                raise ValueError("map iteration repeated key/exceeded capacity")
            count = Miss() if miss else C.c_uint64()
            self.check(self.lib.bpf_map_lookup_elem(fd, C.byref(key), C.byref(count)), "read edge")
            if miss:
                rows.append({"key": [hex(v) for v in identity], "count": count.count,
                             "phase_counts": dict(zip(PHASES, count.phase_counts)),
                             "first_pid": count.first_pid_tgid >> 32,
                             "first_tid": count.first_pid_tgid & 0xffffffff,
                             "first_ns": count.first_ns,
                             "first_comm": bytes(count.comm).decode(errors="replace")})
            else:
                rows.append([*(hex(v) for v in identity), count.value])
            seen.add(identity)
            previous = key
        return sorted(rows, key=lambda row: row["key"] if miss else row)

    def close(self):
        if self.obj:
            self.lib.bpf_object__close(self.obj)
            self.obj = None


def control(command, program_fd=0):
    # ioctl copies sizeof(union ekcfi_attr), not just the active field.
    with open("/proc/ekcfi", "r+b", buffering=0) as f:
        fcntl.ioctl(f.fileno(), command, struct.pack("<I20x", program_fd))


def quiesce():
    """Wait for old preempt-disabled module/BPF readers, not a quiet heuristic.

    On the supported x86-64 Linux ABI, MEMBARRIER_CMD_GLOBAL calls
    synchronize_rcu(). Keep the object references until this grace period.
    """
    if os.uname().machine != "x86_64":
        raise ValueError("dynamic controller currently supports x86_64 only")
    libc = C.CDLL(None, use_errno=True)
    syscall = libc.syscall
    syscall.restype = C.c_long
    syscall.argtypes = [C.c_long, C.c_int, C.c_int]
    available = syscall(324, 0, 0)
    if available < 0 or not available & 1:
        raise ValueError("MEMBARRIER_CMD_GLOBAL unavailable; cannot safely snapshot")
    if syscall(324, 1, 0) < 0:
        raise OSError(C.get_errno(), "MEMBARRIER_CMD_GLOBAL")


def run_phases(command, estimate, counters, phase_log=None, set_phase=None):
    """Run margins inside the attached learner, retaining failed phase evidence."""
    phases = []

    def sample():
        if counters is None:
            return None
        value = counters()
        if value["stack_errors"] or value["update_errors"]:
            raise ValueError("training capture/map errors: " + json.dumps(value, sort_keys=True))
        return value

    def publish():
        if phase_log:
            write_json(phase_log, {"estimated_workload_seconds": estimate,
                                 "idle_seconds_each": estimate / 10, "phases": phases})

    for name in ("idle-pre", "workload", "idle-post"):
        if set_phase:
            set_phase(name)
        phase = {"name": name, "started_monotonic": time.monotonic(),
                 "started_unix": time.time(), "counters_start": sample(), "complete": False}
        phases.append(phase)
        publish()
        print("dynamic-cfg phase=" + name, flush=True)
        process = None
        try:
            if name == "workload":
                process = subprocess.Popen(command, start_new_session=True)
                while process.poll() is None:
                    sample()
                    time.sleep(1)
                phase["returncode"] = process.returncode
                if process.returncode:
                    raise RuntimeError("workload failed: " + str(process.returncode))
            else:
                deadline = time.monotonic() + estimate / 10
                while time.monotonic() < deadline:
                    sample()
                    time.sleep(min(1, max(0, deadline - time.monotonic())))
            phase["counters_end"] = sample()
            phase["complete"] = True
        finally:
            if process is not None and process.poll() is None:
                # The launched foreground job owns this group; never kill by name.
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
            phase["ended_monotonic"] = time.monotonic()
            phase["ended_unix"] = time.time()
            phase["elapsed_seconds"] = phase["ended_monotonic"] - phase["started_monotonic"]
            if set_phase:
                set_phase("lifecycle")
            publish()
    return phases


def run(args):
    state_dir = Path(args.state_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    with (state_dir / "controller.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        run_locked(args, state_dir)


def run_locked(args, state_dir):
    state_path = state_dir / "state.json"
    current = provenance(args)
    quiesce()
    training = args.mode == "learn"
    diagnostic = args.mode == "observe"
    monitoring = args.mode == "monitor"
    portable = (diagnostic or monitoring) and bool(getattr(args, "portable_audit", None))
    initialize = ((diagnostic and getattr(args, "initialize_observe", False)) or
                  (monitoring and getattr(args, "initialize_monitor", False)))
    if portable:
        validate_portable_audit(args, current)
    reuse = training and args.reuse_clean_module
    if training:
        if Path(args.cfg).exists() or (state_path.exists() and not reuse):
            raise ValueError("learning requires a fresh owned module/state directory and new CFG path")
        if reuse and json.loads(state_path.read_text()) != {"provenance": current, "clean": True}:
            raise ValueError("previous session not clean or module identity changed")
        rows = None
    else:
        if initialize:
            if state_path.exists():
                raise ValueError("initial portable session requires fresh owned module/state directory")
        else:
            state = json.loads(state_path.read_text())
            if state != {"provenance": current, "clean": True}:
                raise ValueError("previous session not clean or module identity changed")
        rows = load_snapshot(args.cfg, current,
                             allow_observe_only=diagnostic and portable,
                             allow_monitor_only=monitoring and portable)
    object_name = "dynamic_observe.o" if diagnostic else (
        "dynamic_learn.o" if training else "dynamic_monitor.o")
    bpf = BPF(Path(args.build_dir) / object_name)
    attached, initialized, clean, workload_ok = False, (not training or reuse) and not initialize, False, False
    result = {"mode": args.mode, "messages": False,
              "policy_behavior": "silent-nonblocking-monitor",
              "enforcement_active": False, "provenance": current, "valid": False,
              "accounting_enabled": training or diagnostic}
    if portable and monitoring:
        result["portable_monitor"] = True
        result["portable_audit_sha256"] = digest(args.portable_audit)
    if args.mode == "enforce":
        result["deprecated_mode_alias"] = "enforce"
    try:
        bpf.configure({"learn": 0, "monitor": 1, "enforce": 1, "observe": 2}[args.mode], False)
        if rows is not None:
            for parent, caller, callee, count in rows:
                bpf.update(bpf.edges, Edge(*(int(x, 16) for x in (parent, caller, callee))),
                           C.c_uint64(count))
            bpf.freeze(bpf.edges)
            # Verify the entire installed set, including 64-bit identities.
            if bpf.dump() != rows:
                raise ValueError("monitor map differs from fixed snapshot")
            result["frozen_before"] = {"unique_edges": len(rows),
                "rows_sha256": hashlib.sha256(canonical(rows)).hexdigest(),
                "file_sha256": digest(args.cfg)}
        write_json(state_path, {"provenance": current, "clean": False})
        control(ATTACH, bpf.prog_fd)
        attached = True
        if (training and not reuse) or initialize:
            subprocess.run([args.patcher, "-m", "trace", "-v", args.vmlinux], check=True)
            initialized = True
        else:
            control(ENABLE)
        print("dynamic-cfg phase=" + args.mode + " messages=False"
              + " enforcement=" + str(result["enforcement_active"]), flush=True)
        command = args.command
        if command and command[0] == "--":
            command = command[1:]
        if command:
            if args.estimated_workload_seconds is not None:
                result["phases"] = run_phases(command, args.estimated_workload_seconds,
                                             bpf.counters if training or diagnostic else None, args.phase_log,
                                             bpf.set_phase if diagnostic else None)
                result["estimated_workload_seconds"] = args.estimated_workload_seconds
                result["idle_seconds_each"] = args.estimated_workload_seconds / 10
                result["workload_returncode"] = 0
            else:
                completed = subprocess.run(command, check=False)
                result["workload_returncode"] = completed.returncode
                if completed.returncode:
                    raise RuntimeError("workload failed: " + str(completed.returncode))
        time.sleep(args.seconds)
        result["workload_complete"] = True
        if module_topology() != current["loaded_modules"]:
            raise ValueError("kernel modules changed during workload; CFG identities not stable")
        workload_ok = True
    finally:
        try:
            if attached:
                control(DISABLE)
                control(DETACH)
                quiesce()
                clean = initialized
            result["counters"] = bpf.counters() if training or diagnostic else None
            if training and clean and workload_ok:
                bpf.freeze(bpf.edges)
                rows = bpf.dump()
                result["unique_edges"] = len(rows)
                validate_training(rows, result["counters"])
                write_json(args.cfg, seal(current, rows, result["counters"]))
            elif not training:
                result["unique_edges"] = len(rows)
                if diagnostic and result["counters"]["calls"] != (result["counters"]["hits"] +
                        result["counters"]["misses"] + result["counters"]["stack_errors"]):
                    raise ValueError("monitor accounting mismatch")
                if diagnostic and result["counters"]["deny_decisions"] != (result["counters"]["misses"] +
                        result["counters"]["stack_errors"]):
                    raise ValueError("deny accounting mismatch")
                if bpf.dump() != rows:
                    raise ValueError("monitor mutated learned CFG")
                result["frozen_after"] = {"unique_edges": len(rows),
                    "rows_sha256": hashlib.sha256(canonical(bpf.dump())).hexdigest(),
                    "file_sha256": digest(args.cfg)}
                if result["frozen_after"] != result["frozen_before"]:
                    raise ValueError("frozen CFG changed")
            measurement_valid = workload_ok and clean
            if training or diagnostic:
                measurement_valid = (measurement_valid and
                    not result["counters"]["stack_errors"] and not result["counters"]["update_errors"] and
                    bool(result["counters"]["calls"]))
            if diagnostic:
                result["miss_edges"] = bpf.dump(bpf.map("unlearned"), miss=True)
                result["exact_phase_counters"] = {
                    name: bpf.counters(bpf.map("phase_stats"), i) for i, name in enumerate(PHASES)}
                if sum(edge["count"] for edge in result["miss_edges"]) != result["counters"]["misses"]:
                    raise ValueError("full unlearned map/accounting mismatch")
                for field in FIELDS:
                    if sum(s[field] for s in result["exact_phase_counters"].values()) != result["counters"][field]:
                        raise ValueError("phase/global counter mismatch: " + field)
                for name in PHASES:
                    if sum(edge["phase_counts"][name] for edge in result["miss_edges"]) != (
                            result["exact_phase_counters"][name]["misses"]):
                        raise ValueError("phase miss-map/accounting mismatch: " + name)
                if any(sum(edge["phase_counts"].values()) != edge["count"] for edge in result["miss_edges"]):
                    raise ValueError("miss row phase accounting mismatch")
            result["measurement_valid"] = measurement_valid
            if not training:
                result["coverage_complete_for_observed_callbacks"] = (
                    measurement_valid and not result["counters"]["misses"]) if diagnostic else None
            result["valid"] = result["measurement_valid"]
        finally:
            if clean:
                write_json(state_path, {"provenance": current, "clean": True})
            if args.report:
                write_json(args.report, result)
            print(json.dumps(result, sort_keys=True), flush=True)
            bpf.close()


def main():
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    if sys.argv[1:2] == ["union"]:
        parser = argparse.ArgumentParser(description="Offline strict-provenance CFG union")
        parser.add_argument("mode", choices=("union",))
        parser.add_argument("--cfg", required=True, help="new union snapshot output")
        parser.add_argument("--report")
        parser.add_argument("snapshots", nargs="+")
        args = parser.parse_args()
        try:
            print(json.dumps(union_snapshots(args.snapshots, args.cfg, args.report), sort_keys=True))
        except (OSError, ValueError, KeyError) as error:
            print("dynamic-cfg ERROR: " + str(error), file=sys.stderr, flush=True)
            return 1
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("learn", "monitor", "enforce", "observe", "verify",
                                         "prepare-observe", "prepare-monitor"),
                        help="enforce is a deprecated alias for the nonblocking monitor")
    for field in ("vmlinux", "system-map", "module", "patcher", "build-dir", "cfg", "state-dir"):
        parser.add_argument("--" + field, required=True)
    parser.add_argument("--report")
    parser.add_argument("--seconds", type=float, default=2)
    parser.add_argument("--quiet-messages", action="store_true",
                        help="deprecated compatibility option; policies are always silent")
    parser.add_argument("--reuse-clean-module", action="store_true",
                        help="learn a fresh independent map after a clean session on the same module")
    parser.add_argument("--estimated-workload-seconds", type=float,
                        help="learn with foreground idle margins each 10%% of this estimate")
    parser.add_argument("--phase-log", help="persist live phase timing and counter boundary samples")
    parser.add_argument("--allow-verified-reboot", action="store_true")
    parser.add_argument("--source-cfg")
    parser.add_argument("--kernel-config")
    parser.add_argument("--expected-config-sha256")
    parser.add_argument("--portable-audit", help="required audit for a derived portable snapshot")
    parser.add_argument("--initialize-observe", action="store_true",
                        help="initialize patches on a fresh exclusively owned module; no learning")
    parser.add_argument("--initialize-monitor", action="store_true",
                        help="initialize patches on a fresh exclusively owned module for portable monitor")
    argv = sys.argv[1:]
    split = argv.index("--") if "--" in argv else len(argv)
    args = parser.parse_args(argv[:split])
    args.command = argv[split + 1:]
    if args.seconds < 0 or args.seconds > 60:
        parser.error("small validation idle interval must be 0..60 seconds")
    if args.reuse_clean_module and args.mode != "learn":
        parser.error("--reuse-clean-module requires learn")
    if args.allow_verified_reboot and args.mode not in ("prepare-observe", "prepare-monitor"):
        parser.error("--allow-verified-reboot requires prepare-observe or prepare-monitor")
    if args.portable_audit and args.mode not in ("observe", "monitor", "verify"):
        parser.error("--portable-audit is OBSERVE/MONITOR/verify-only")
    if args.initialize_observe and (args.mode != "observe" or not args.portable_audit):
        parser.error("--initialize-observe requires observe and --portable-audit")
    if args.initialize_monitor and (args.mode != "monitor" or not args.portable_audit):
        parser.error("--initialize-monitor requires monitor and --portable-audit")
    if args.mode in ("prepare-observe", "prepare-monitor") and not all((args.allow_verified_reboot,
            args.source_cfg, args.kernel_config, args.expected_config_sha256, args.report)):
        parser.error(args.mode + " needs explicit permission, source CFG, exact config/hash, and audit report")
    if args.estimated_workload_seconds is not None and (
            args.mode not in ("learn", "observe") or
            not args.command or args.seconds != 0 or
            not math.isfinite(args.estimated_workload_seconds) or args.estimated_workload_seconds <= 0):
        parser.error("margins require learn or observe, a command, --seconds 0 and a positive estimate")
    try:
        if args.mode == "prepare-observe":
            prepare_observe(args)
        elif args.mode == "prepare-monitor":
            prepare_monitor(args)
        elif args.mode == "verify":
            current = provenance(args)
            audited = validate_portable_audit(args, current) if args.portable_audit else None
            rows = load_snapshot(args.cfg, current,
                                 allow_observe_only=(audited == "observe"),
                                 allow_monitor_only=(audited == "monitor"))
            print(json.dumps({"verified_edges": len(rows)}))
        else:
            run(args)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.CalledProcessError) as error:
        print("dynamic-cfg ERROR: " + str(error), file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
