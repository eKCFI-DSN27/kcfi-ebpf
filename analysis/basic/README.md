By "basic" in directory name, it means analysis using standard toolchains
(binutils, LLVM), instead of specialized tools such as KallGraph or TyPM.

`get-bc-list.sh` sorts bitcode paths in the C locale. Keep this ordered file
and its hash, not just the set of object names. A rebuild may have a different
absolute workspace prefix.

`run-all.sh` writes `function-sloc-and-addresses.txt` in the existing
`file:line+symbol address` format using `get-kernel-function-decl-sloc.py`.
It uses the outermost DWARF function declaration, matching what the analyzers
print; the first machine instruction may be attributed to an inlined header.
Unknown declarations remain `??:0`. When replaying historical results, **do
not overwrite the old entry-line map**. Generate the declaration map under a
new name and pass it with `stat.py --kfuncmap`.

`make link-evidence` builds the IR/ELF census using the matched LLVM toolchain
(`LLVM_BIN=/path/to/llvm/build/bin`, LLVM 16 in the evaluated build) and
OpenSSL libcrypto. `run-all.sh` also generates `link-evidence.jsonl`. To
replay, use **the exact ordered bitcode list (and its objects) the analyzer
read**, original source root for debug paths, and its original statically
linked executable:

```
./link-evidence /absolute/bc.list /original/linux /archive/vmlinux > new.jsonl
```

The census contains all IR function definitions, linkage, defining compile
units and indirect calls (including unlocated calls), executable symbol and DWARF ownership, and
original `.kcfi_callsite_hashes` PCs/types/inline origins. For weak bindings,
ELF references must be real relocations from allocated text/data (normally
`--emit-relocs`), not debug-section references. List/ELF digests and complete
record counts are required at load time; per-object hashes are archived too.
The source root and file names must match the analyzer's path namespace;
there is no basename or nearest-line fallback.

An optional **fourth argument** is the final combined `*.index.bc` saved by
the *same* normal LLD ThinLTO link (`--save-temps`). Only a positive
dead-stripping flag for a matched private/internal body can establish that
the ThinLTO backend converted the body to a declaration. Module hashes alone
cannot attest which link ran: archive the index with its ELF, exact linker
invocation and inputs. Never supply an index from a relink, imported backend
partition, different export set, or a codegen-only/assume-merged pipeline.
Without that provenance omit the argument. Absence of either a function
symbol or a summary is not a dead-body certificate.

`python3 test_link_evidence.py --llvm-bin "$LLVM_BIN" --collector ./link-evidence`
builds a small real ThinLTO executable and tests local copies, an actual
weak/strong binding, verified dead vs unresolved bodies and ELF mismatch.
