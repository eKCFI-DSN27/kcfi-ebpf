## From KallGraph to binary call sites

Save the exact ordered `bc.list`, bitcode, analyzer/SVF revisions, `extapi.bc`,
thread count and complete timestamped run directory. The kernel graph can change
even with the same list, binaries and thread count. Pin one run; do not merge
repeats or select the repeat with the most edges. Analyze the binary from the
same build. The running host kernel is not an input.
Retain/export the matching built `SVF_DIR`; the KallGraph command line does
not accept `-extapi=...`. The historically evaluated SVF located `extapi.bc`
but skipped loading it. Merely saving the file does not establish that its
models were used. Do not relabel an old graph as produced with the restored
model loader.

```sh
bash run-postprocess.sh /path/to/KallGraph-output/20261127_221759 /new/output.jsonl
```

With no arguments the script requires exactly one run in `KallGraph-output`
and writes `KallGraph-processed.txt` (now **JSON Lines**). It requires the
`[analysis done]` marker and checks the graph size against the run log. It
does not guess which run was intended from its modification time.

- New eKCFI KallGraph builds write `ekcfi-final.jsonl` **from the selected
  LLVM functions** after convergence. Declarations use SVF's binding for
  this run; unbound declarations and model-only definitions stay unresolved
  for binary projection. No bitcode rescan or name lookup is needed. The
  numbered upstream-style name-only graphs are also preserved.
- Older runs have only `callgraph<N>`. The converter reads the last **logged**
  round and uses the matching bitcode's **IR names**, not DWARF display names.
  It prefers the run's saved `bc.list`; if absent, the workspace list and
  objects must be the exact ones used for that run.
  Repeated occurrences can refer to distinct declarations of the same sole
  external definition. Competing definitions, local/declaration collisions,
  and missing definitions remain separate error entries for each raw
  occurrence; do not expand such names to every possible definition.

Each record has `site` (`file:line` or null), `type` (IR KCFI operand or
null), and `targets`. Each target has `name`, `sloc` (`file:line` or null),
and, when known, `module`; `error` identifies unresolved definitions.
`occurrences` is the number of raw target entries represented (default one);
qualified targets also retain the `declarations` that resolved to them, if
any. The qualified format identifies the caller by `module`, `function`,
`block` and `instruction`. The footer's `edges` counts raw occurrences, not
deduplicated definitions or binary edges. Use the `stat.py` policy described
in `ec/README` to project these instruction records onto addresses. Archive
the resulting map with its inputs.

The old `site->file:line:name,...` text lacks target identities and can have
silently lost names. Reprocess the **raw** graph in a new directory rather
than treating that file as faithful; `--infer-targets` is an explicit legacy
reader, not a way to recover the lost information.
