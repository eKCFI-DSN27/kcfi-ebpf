"""Instruction records and conservative projection onto the linked kernel."""
import json
import logging
import os
import re
from collections import Counter, defaultdict
from typing import NamedTuple

log = logging.getLogger(__name__)


class Target(NamedTuple):
    name: str
    sloc: str | None
    module: str | None = None
    error: str | None = None


class Record(NamedTuple):
    site: str | None
    type_id: str | None
    module: str | None
    targets: tuple[Target, ...]


def source_line(text, root):
    path, sep, line = text.rpartition(":")
    if not sep or not path or not re.fullmatch(r"[0-9]+", line):
        raise ValueError(f"invalid source location: {text!r}")
    if path != "??":
        path = os.path.normpath(os.path.join(root, path))
    return f"{path}:{int(line)}"


def linked_type_id(ir_id):
    # Match the x86 backend's X86AsmPrinter::MaskKCFIType for the sideband join.
    h = ir_id & 0xffffffff
    if h in (0xfa1e0ff3, 0xfb1e0ff3) or (-h & 0xffffffff) in (0xfa1e0ff3, 0xfb1e0ff3):
        h += 1
    return f"{h:08x}"


def typm_records(filename, root):
    marker = "Mapping declaration functions to actual ones..."
    prefix = "[CallGraph] Indirect call:"
    with open(filename) as stream:
        lines = (line.strip() for line in stream)
        if not any(line == marker for line in lines):
            raise ValueError(f"{filename}: no final TyPM mapping phase")
        nrecords = nedges = 0
        after_targets = False
        for line in lines:
            if after_targets and line.startswith(("[TARGET]", "[??]", "ERROR: print declaration function:")):
                raise ValueError(f"{filename}: extra target beyond declared count: {line}")
            after_targets = False
            if line == "[CallGraph] Done!":
                break
            if not line.startswith(prefix):
                if line.startswith(("[TARGET]", "[CALLER]", "Indirect-call targets:", marker)):
                    raise ValueError(f"{filename}: unexpected final-phase line: {line}")
                continue
            ir = line[len(prefix):].strip()
            module = next(lines, "")
            if not ir or not module or module.startswith("["):
                raise ValueError(f"{filename}: missing instruction or bitcode module")
            type_tag = re.search(r'"kcfi"\(i32 (-?[0-9]+)\)', ir)
            type_id = linked_type_id(int(type_tag[1])) if type_tag else None
            site = None
            for line in lines:
                if not line or line == ir:
                    continue
                caller = re.fullmatch(r"\[CALLER\] (.+?) \+(\d+)(?:\s.*)?", line)
                if caller and site is None:
                    site = source_line(f"{caller[1]}:{caller[2]}", root)
                    continue
                break
            count = re.fullmatch(r"Indirect-call targets: \(([0-9]+)\)", line)
            if not count:
                raise ValueError(f"{filename}: missing target count for {module}: {ir}")
            targets = []
            for _ in range(int(count[1])):
                line = next(lines, "")
                located = re.fullmatch(r"\[TARGET\] (.+) \+(\d+) (\S+)", line)
                if located:
                    targets.append(Target(located[3], source_line(f"{located[1]}:{located[2]}", root)))
                elif match := re.fullmatch(r"\[\?\?\] (\S+)", line):
                    targets.append(Target(match[1], None))
                elif match := re.fullmatch(r"ERROR: print declaration function: (\S+)", line):
                    targets.append(Target(match[1], None, error="declaration"))
                else:
                    raise ValueError(f"{filename}: incomplete/invalid target list for {module}: {ir}")
            nrecords += 1
            nedges += len(targets)
            after_targets = True
            yield Record(site, type_id, module, tuple(targets))
        else:
            raise ValueError(f"{filename}: incomplete final TyPM phase (missing [CallGraph] Done!)")
        expected = {"# Number of indirect calls": nrecords, "@@ Total number of final callees": nedges}
        seen = set()
        for line in lines:
            if line == marker:
                raise ValueError(f"{filename}: multiple TyPM runs")
            label, sep, value = line.partition(":")
            if sep and label in expected:
                if label in seen or not value.strip().isdecimal() or int(value) != expected[label]:
                    raise ValueError(f"{filename}: {label} does not match final records")
                seen.add(label)
        if missing := expected.keys() - seen:
            raise ValueError(f"{filename}: missing TyPM summary: {', '.join(sorted(missing))}")


def kallgraph_records(filename, root, allow_lossy=False):
    records = edges = 0
    footer = False
    old_format = None
    with open(filename) as stream:
        for n, line in enumerate(stream, 1):
            line = line.strip()
            if not line:
                continue
            if old_format is None:
                old_format = not line.startswith("{") and "->" in line
                if old_format and not allow_lossy:
                    raise ValueError(f"{filename}: lossy name-expanded graph; rerun run-postprocess.sh "
                                     "on the raw run directory for faithful translation")
                if old_format:
                    log.warning("Using legacy lossy KallGraph file %s in inferred policy", filename)
            if old_format:
                site, callees = line.split("->")
                targets = []
                for item in filter(None, callees.split(",")):
                    sloc, name = item.rsplit(":", 1)
                    targets.append(Target(name, source_line(sloc, root)))
                yield Record(source_line(site, root), None, None, tuple(targets))
                continue
            obj = json.loads(line)
            if footer:
                raise ValueError(f"{filename}:{n}: record after footer")
            if "records" in obj:
                if (obj["records"], obj["edges"]) != (records, edges):
                    raise ValueError(f"{filename}:{n}: KallGraph footer count mismatch")
                footer = True
                continue
            tid = obj["type"]
            if tid is not None and (type(tid) is not int or not 0 <= tid <= 0xffffffff):
                raise ValueError(f"{filename}:{n}: invalid KCFI operand {tid!r}")
            targets = []
            for t in obj["targets"]:
                copies = t.get("occurrences", 1)
                if type(copies) is not int or copies < 1:
                    raise ValueError(f"{filename}:{n}: invalid target occurrence count {copies!r}")
                target = Target(t["name"], source_line(t["sloc"], root) if t["sloc"] else None,
                                t.get("module"), t.get("error"))
                targets.extend([target] * copies)
            records += 1
            edges += len(targets)
            yield Record(source_line(obj["site"], root) if obj["site"] else None,
                         linked_type_id(tid) if tid is not None else None, obj.get("module"), tuple(targets))
    if not old_format and not footer:
        raise ValueError(f"{filename}: missing KallGraph completion footer")


def report_counts(label, counts):
    log.warning("%s %s", label, " ".join(f"{key}={counts[key]}" for key in sorted(counts)))


def faithful_cfi(records, calls, functions, evidence=None, *, distinct_unqualified=False):
    """Project agreeing complete records, never a union of different calls."""
    from link_projection import TargetProjector
    sites = defaultdict(list)
    owners = defaultdict(set)
    raw = Counter()
    for r in records:
        sites[r.site].append(r)
        raw["records"] += 1
        raw["targets"] += len(r.targets)
        if not r.targets:
            raw["empty_records"] += 1
        if r.site is None or r.site.endswith(":0"):
            raw["records_without_line"] += 1
        for t in r.targets:
            if t.module and t.sloc:
                owners[t.sloc, t.name].add(os.path.normpath(t.module))
            if t.error or not t.sloc:
                raw["target_" + (t.error or "no_location")] += 1
    raw["shared_lines"] = sum(len(rr) > 1 for s, rr in sites.items() if s and not s.endswith(":0"))
    report_counts("STATIC_RAW_COUNTS", raw)

    cfi = {}
    counts = Counter()
    projector = TargetProjector(functions, owners, evidence, distinct_unqualified)
    for site, binaries in calls.items():
        by_type = Counter(h for _, _, h in binaries)
        for h, n in by_type.items():
            applicable = [r for r in sites.get(site, ()) if r.type_id in (None, h)]
            tags, errors = set(), set()
            why = None
            if site.endswith(":0"):
                why = "no_location"
            elif not applicable:
                why = "type_mismatch" if site in sites else "absent"
            elif len(by_type) > 1 and any(r.type_id is None for r in applicable):
                why = "ambiguous_binary_site"
            elif evidence:
                why = evidence.site_problem(site, h, applicable)
            elif n > 1 and len(applicable) != n:
                # The declaration-only compatibility path cannot exclude
                # unreported IR calls or native TUs at a shared source line.
                why = "missing_copy_evidence"
            if not why:
                alternatives = set()
                for r in applicable:
                    addresses, err, flags = projector.record(r.targets)
                    alternatives.add(addresses)
                    errors.update(err)
                    tags.update(flags)
                if errors:
                    why = "unmappable_target"
                elif len(alternatives) != 1:
                    why = "conflicting_records"
                else:
                    addresses = alternatives.pop()
                    if not addresses:
                        why = "link_empty" if "verified_absent" in tags else "analyzer_empty"
                    if n > 1 and n != len(applicable):
                        tags.add("copy_multiplicity")
            for _, caller, typ in binaries:
                if typ != h:
                    continue
                problem = why
                if evidence and not problem:
                    problem = evidence.binary_problem(site, h, caller) or why
                if problem:
                    counts["site_" + problem] += 1
                    if errors and problem == "unmappable_target":
                        counts.update("sites_with_" + reason for reason in {e for _, e in errors})
                        log.debug("UNMAPPABLE %s %s %s", caller, site,
                                  " ".join(f"{name}:{err}" for name, err in sorted(errors)))
                    log.debug("EXCLUDED %s %s %s %s", caller, site, h, problem)
                else:
                    cfi[caller] = [f"{a:x}" for a in sorted(addresses)]
                    if tags:
                        counts.update("emitted_with_" + tag for tag in tags)
                        log.debug("PROJECTED %s %s %s", caller, site, " ".join(sorted(tags)))
    counts["site_emitted"] = len(cfi)
    counts["edges_emitted"] = sum(map(len, cfi.values()))
    report_counts("GEN_CFI_COUNTS policy=faithful", counts)
    return cfi


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Validate a complete static graph before publishing it.")
    parser.add_argument("analyzer", choices=("typm", "kallgraph"))
    parser.add_argument("filename")
    parser.add_argument("--expected-edges", type=int, help="edge count in the separate solver log")
    args = parser.parse_args()
    reader = typm_records if args.analyzer == "typm" else kallgraph_records
    edges = sum(len(r.targets) for r in reader(args.filename, "."))
    if args.expected_edges is not None and edges != args.expected_edges:
        parser.error(f"{args.filename}: found {edges} edges, solver reported {args.expected_edges}")
