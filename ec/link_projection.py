"""Use positive IR/ELF identity evidence; never complete a target set by guessing."""
import hashlib
import json
import os
import re
from collections import Counter, defaultdict
from functools import lru_cache
from typing import NamedTuple


def original_name(name):
    return re.sub(r"\.llvm\.[0-9]+$", "", name)


def file_sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


class Definition(NamedTuple):
    module: str
    name: str
    sloc: str
    cu: str
    kind: str
    dead: bool
    debug_name: str


class Entry(NamedTuple):
    name: str
    addr: int
    cu: str
    sloc: str
    owner: str
    executable: bool
    binding: int
    visibility: int
    external: bool
    referenced: bool

    def belongs_to(self, d):
        return (self.executable and d.cu and d.debug_name and
                (self.cu, self.sloc, self.owner) == (d.cu, d.sloc, d.debug_name))


class LinkEvidence:
    def __init__(self):
        self.defs = defaultdict(list)
        self.names = defaultdict(list)
        self.symbols = defaultdict(list)
        self.other = set()
        self.calls = defaultdict(Counter)
        self.origins = defaultdict(set)
        self.unlocated = defaultdict(set)
        self.opaque = set()
        self.pcs = {}
        self.modules = {}

    @classmethod
    def load(cls, filename, elf, bc_list, type_id):
        result = cls()
        footer = None
        nsymbols = 0
        elf_other = False
        with open(filename) as stream:
            for line in stream:
                row = json.loads(line)
                if footer is not None:
                    raise ValueError(f"{filename}: data after footer")
                if "module" in row:
                    m = os.path.normpath(row["module"])
                    if m in result.modules:
                        raise ValueError(f"{filename}: duplicate module {m}")
                    result.modules[m] = row["sha256"]
                    for fields in row["defs"]:
                        d = Definition(m, *fields)
                        result.defs[d.sloc, d.name].append(d)
                        result.names[d.name].append(d)
                    result.other.update(row["other"])
                    result.opaque.update(tuple(scope) for scope in row["opaque"])
                    for site, tid, cu, fn in row["calls"]:
                        h = type_id(tid) if tid is not None else None
                        result.calls[site][m, h] += 1
                        if not site:
                            result.unlocated[h].add((cu, fn))
                        elif cu and fn:
                            result.origins[site, h].add((cu, fn))
                elif "sym" in row:
                    name, addr, *fields = row["sym"]
                    entry = Entry(name, int(addr, 16), *fields)
                    for alias in {name, original_name(name)}:
                        result.symbols[alias].append(entry)
                    nsymbols += 1
                elif "elf_other" in row and not elf_other:
                    elf_other = True
                    result.other.update(row["elf_other"])
                    for addr, tid, site, cu, fn in row["pcs"]:
                        pc = site, f"{tid:08x}", cu, fn
                        if result.pcs.setdefault(addr, pc) != pc:
                            raise ValueError(f"{filename}: conflicting linked call at {addr}")
                elif row.get("format") == "ekcfi-link-v1":
                    footer = row
                else:
                    raise ValueError(f"{filename}: unexpected evidence record")
        if (not footer or not elf_other or not nsymbols or not result.modules or
                (footer["modules"], footer["symbols"]) != (len(result.modules), nsymbols)):
            raise ValueError(f"{filename}: incomplete link evidence")
        if footer["bc_list_sha256"] != file_sha256(bc_list):
            raise ValueError(f"{filename}: link evidence is for a different analyzer input list")
        if footer["elf_sha256"] != file_sha256(elf):
            raise ValueError(f"{filename}: link evidence is for a different ELF")
        return result

    def checked_typm_universe(self, filename):
        """A stripped log cannot certify that raw local occurrences exhaust the input universe."""
        expected = list(self.modules)
        with open(filename) as stream:
            for line in stream:
                if m := re.fullmatch(r"\[CallGraph\] Initializing (\d+) modules #0 Initializing: (.+)\n?", line):
                    if int(m[1]) != len(expected) or os.path.normpath(m[2]) != expected[0]:
                        raise ValueError("TyPM initialization list does not match link evidence")
                    for i, module in enumerate(expected[1:], 1):
                        m = re.fullmatch(rf"\.#{i} Initializing: (.+)\n?", next(stream, ""))
                        if not m or os.path.normpath(m[1]) != module:
                            raise ValueError(f"TyPM initialization module {i} does not match link evidence")
                    return True
                if "Mapping declaration functions to actual ones..." in line:
                    break
        return False

    def binary_problem(self, site, h, caller):
        pc = self.pcs.get(caller)
        if not pc or pc[:2] != (site, h) or pc[2:] not in self.origins.get((site, h), ()):
            return "no_binary_correspondence"
        cu, fn = pc[2:]
        # A missing line in this scope can be attributed to an adjacent
        # instruction; nodebug inlining can even replace the original scope.
        possible = {(cu, fn), (cu, ""), ("", fn), ("", "")}
        if not possible.isdisjoint(self.opaque) or any(
                not possible.isdisjoint(self.unlocated.get(tid, ())) for tid in (h, None)):
            return "unlocated_ir_origin"
        return None

    def site_problem(self, site, h, records):
        """Missing analyzer rows on the same IR line/type aren't clone evidence."""
        ir = self.calls.get(site, {})
        pool = {m: n for (m, tid), n in ir.items() if tid == h}
        if not pool:
            return "no_ir_correspondence"
        if any(r.type_id is None for r in records) and any(tid != h for _, tid in ir):
            return "ambiguous_binary_site"
        known = Counter(os.path.normpath(r.module) for r in records if r.module)
        if any(n > pool.get(m, 0) for m, n in known.items()):
            return "no_ir_correspondence"
        if len(records) != sum(pool.values()):
            return "incomplete_ir_correspondence"
        return None

    def weak_binding(self, d, starts):
        group = self.names[d.name]
        strong = [f for f in group if f.kind == "strong"]
        entries = self.symbols[d.name]
        if (len(strong) != 1 or len(entries) != 1 or d.name in self.other or
                any(f.kind not in ("weak", "strong") for f in group)):
            return None
        e, winner = entries[0], strong[0]
        # A hidden external is often localized by the final kernel link. A
        # LOCAL spelling alone is not a binding: require the actual strong CU,
        # an external subprogram DIE and a retained loadable-section relocation.
        if (e.name == d.name and e.belongs_to(winner) and e.external and e.referenced and
                (e.binding == 1 or (e.binding == 0 and e.visibility == 2)) and
                starts.get((winner.sloc, winner.name)) == {e.addr}):
            return e.addr
        return None

    def resolve(self, key, modules, unknown, distinct_unqualified, starts):
        sloc, name = key
        defs = self.defs.get(key, ())
        if not defs:
            return (), "no_ir_definition", ()
        selected = [d for d in defs if d.module in modules]
        tags = set()
        if len(selected) != len(modules):
            return (), "ambiguous_identity", ()
        if unknown:
            # TyPM prints one row per member of a SmallPtrSet<Function *>.
            # Equal counts alone prove nothing. Only a *complete* census of
            # this input list can show that the printed set exhausts the key.
            if modules or unknown != len(defs) or (unknown > 1 and
                    (not distinct_unqualified or any(d.kind != "local" for d in defs))):
                return (), "ambiguous_identity", ()
            selected = defs
            if unknown > 1:
                tags.add("full_local_set")
        matches = starts.get(key, set())
        symbols = self.symbols.get(name, ())
        if any(e.sloc == sloc and e.executable and e.addr not in matches for e in symbols):
            return (), "incomplete_address_table", ()
        entries = [e for e in symbols if e.addr in matches]
        result = set()
        for d in selected:
            if d.kind == "weak" and any(f.kind == "strong" for f in self.names[name]):
                addr = self.weak_binding(d, starts)
                if addr is None:
                    return (), "unverified_binding", ()
                result.add(addr)
                tags.add("weak_binding")
                continue
            if d.kind == "local":
                # The linked ELF may include native inputs not in bc.list, or
                # two analyzed modules built from the same main source file.
                # Require a positive, unique defining TU at each entry. Never
                # give a qualified subset every address sharing its header.
                same_cu = [f for f in defs if f.cu == d.cu]
                if len(same_cu) != 1 or not d.cu:
                    return (), "ambiguous_identity", ()
                if ({e.addr for e in entries} != matches or
                        any(not e.cu or not e.owner or e.sloc != sloc for e in entries) or
                        any(e.name != name and e.name in self.names for e in entries)):
                    return (), "ambiguous_address", ()
                own = [e for e in entries if e.cu == d.cu]
                if d.dead:
                    if own or any(not e.cu or e.belongs_to(d) for e in symbols):
                        return (), "conflicting_link_evidence", ()
                    tags.add("verified_absent")
                    continue
                if len(own) != 1 or not own[0].belongs_to(d):
                    return (), "no_address" if not own else "ambiguous_address", ()
                result.add(own[0].addr)
                if len(defs) > 1 or len(matches) > 1:
                    tags.add("local_cu")
            elif len(defs) == 1 and len(matches) == 1 and any(e.belongs_to(d) for e in entries):
                result.update(matches)
            else:
                return (), "ambiguous_address" if matches else "no_address", ()
        return result, None, tags


class TargetProjector:
    def __init__(self, functions, owners, evidence, distinct_unqualified):
        self.starts = defaultdict(set)
        for key, addresses in functions.items():
            sloc, name = key.rsplit("+", 1)
            for alias in {name, original_name(name)}:
                self.starts[sloc, alias].update(int(addr, 16) for addr in addresses)
        self.owners = owners
        self.evidence = evidence
        self.distinct_unqualified = distinct_unqualified
        self.group = lru_cache(maxsize=None)(self._group)

    def _group(self, key, modules, unknown):
        if self.evidence:
            return self.evidence.resolve(key, modules, unknown, self.distinct_unqualified, self.starts)
        if (unknown > 1 or (unknown and modules) or len(modules) > 1 or
                len(self.owners.get(key, ())) > 1):
            return (), "ambiguous_identity", ()
        matches = self.starts.get(key, ())
        if len(matches) != 1:
            return (), "ambiguous_address" if matches else "no_address", ()
        return matches, None, ()

    def record(self, targets):
        groups = defaultdict(list)
        errors, tags, addresses = set(), set(), set()
        for t in targets:
            if t.error or not t.sloc or t.sloc.endswith(":0"):
                errors.add((t.name, t.error or "no_target_location"))
            else:
                groups[t.sloc, t.name].append(os.path.normpath(t.module) if t.module else None)
        for key, rows in groups.items():
            modules = frozenset(m for m in rows if m is not None)
            unknown = rows.count(None)
            if len(modules) < len(rows) - unknown:
                tags.add("repeated_definition")
            addrs, error, why = self.group(key, modules, unknown)
            if error:
                errors.add((key[1], error))
            else:
                addresses.update(addrs)
                tags.update(why)
        return frozenset(addresses), errors, tags
