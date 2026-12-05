# Learned callsite CFG (`callsite-dynamic`)

The sibling `artifact` campaign runs it as the eighth slot.
It remains separate from `make all`; campaign preparation explicitly builds
the isolated `dynamic-cfg` target and runs its native checks.

The campaign's separate `policy_cache: false` default (shell
`POLICY_CACHE=off`) compiles out the TyPM/KallGraph last-edge cache. Dynamic
csCFG, fn-entry, and fn-type have no additional result cache in
either mode; enabling it does not change this policy's objects, stack capture,
or map lookups. Campaign cache metadata still applies to the whole comparison
and cannot be changed during resume.

The campaign trains **all four workloads**, unions their independent snapshots,
then replays **all four** against the frozen union in OBSERVE. Any missing
profile, capture error, changed map or provenance mismatch aborts preparation.
Misses are counted coverage diagnostics and do not abort the campaign.
All policies silently allow every callback; these are overhead-only monitors,
not security enforcement. Training and validation artifacts are not overhead
samples. The fixed monitor loader stays
attached throughout measured workloads and publishes a checked frozen report.
Because strict snapshot identity includes the boot and module instance,
this preparation is repeated on each dynamic configuration boot (including
standalone Redis/Kbuild runs); archived reboot-derived OBSERVE snapshots
cannot be used for ordinary fixed-monitor measurements.

Known benign misses remain in the current trained union. Diagnostic OBSERVE
reports them without blocking execution or rejecting an otherwise valid replay.
Passing observed coverage is not a guarantee against a future legitimate miss.
There is no active security enforcement in any policy program.

The legacy `experiments/bench-callsite.sh` uses the dynamic csCFG and requires
`DYNAMIC_SESSION=/absolute/path/to/an/already-prepared/same-boot/session`.
It refuses to insert another module or train during measurement and writes
`results/callsite-dynamic`.

The training program allows every callback and records a full-width
`(parent, caller, callee)` key in a preallocated, bounded hash map. `caller`
is the trampoline return address (the instrumented indirect-call address);
the compiler moves the target into RAX before its five-byte patch region.
The parent is `stack[1]` from `bpf_get_stack(ctx, stack, 16, 3)`, the
callsite (parent, caller, callee) granularity. There is no task-name filter, trace
text parsing, sampling of the learning set, array scan, or address truncation.
Concurrent insertions use `BPF_NOEXIST` and explicitly handle `-EEXIST`.
Existing-edge observation counts and per-CPU counters use atomic increments.
These are dynamic-csCFG diagnostics: `calls`, `hits` and `misses` count callback
occurrences, not distinct known/unknown edges. Learning counts newly inserted
(`learned`) and repeated (`existing`) observations; `stack_errors` and
`update_errors` count capture/map failures. OBSERVE also keeps per-phase totals
and per-unlearned-edge occurrence counts. None runs in production monitoring.

## Build without touching experimental binaries

On a host with BPF-enabled clang, system libbpf headers/runtime, and the
existing compatible module header:

```sh
make -C ebpf dynamic-cfg \
  DYNAMIC_OUT=/absolute/path/to/a/new/build-directory \
  DYNAMIC_CC=/path/to/clang MOD_PATH=/path/to/existing/mod
python3 -m unittest discover -s tools -p test_dynamic_cfg.py
```

The output directory must not exist. This only builds two new BPF objects and
three focused native tests; it never invokes a kernel/module build, regenerates
static includes, or replaces existing policies.

## Learn once, snapshot, then check

Use a dedicated idle target, boot its existing experimental kernel with
`nokaslr`, and insert a **fresh, exclusively owned** compatible `ekcfi.ko`.
Do not use these commands against an already-attached policy: the legacy
module cannot safely reject a second attachment. Root is required; policy
validation uses counters and map checks, not trace messages.

```sh
sudo insmod /path/to/existing/mod/ekcfi.ko
common=(--vmlinux /path/to/existing/linux/vmlinux
        --system-map /path/to/existing/linux/System.map
        --module /path/to/existing/mod/ekcfi.ko
        --patcher /path/to/existing/ekcfi_test/target/release/ekcfi_test
        --build-dir /absolute/path/to/new/build-directory
        --cfg /absolute/path/to/new/cfg.json
        --state-dir /absolute/path/to/new/state-directory)

sudo python3 tools/dynamic_cfg.py learn "${common[@]}" \
  --report learn.json --seconds 3 -- sh -c 'uname -a; /bin/true; sleep 1; uname -a'
sudo python3 tools/dynamic_cfg.py observe "${common[@]}" \
  --report observe.json --seconds 3 -- sh -c 'uname -a; /bin/true; sleep 1; uname -a'
sudo python3 tools/dynamic_cfg.py verify "${common[@]}"
```

Policies never emit printk messages, including when the reserved configuration
field `messages` is nonzero. Only learning and diagnostic OBSERVE use counters.
`--quiet-messages` remains an accepted deprecated no-op for compatibility.
Loader errors and report output remain available.

`learn` uses the unchanged patcher once, audits its NOP scan against the
canonical `.kcfi_callsite_hashes` `.text` sites, executes the foreground
command once, then waits for the requested short idle interval. It disables
all patches, detaches its own program, and uses `MEMBARRIER_CMD_GLOBAL`
(`synchronize_rcu()` on the supported x86-64 kernel) before freezing/exporting
the map. Unsupported grace-period support is an error, not a timed guess.
Capture failures, capacity/allocation errors, empty training, changed module
topology, and inconsistent edge/counter totals prevent a valid CFG export.
The capture interval includes policy activation/teardown and other eligible
kernel activity around the foreground workload, not just that process.

`observe` and `monitor` both load the **fixed** snapshot into a map marked
`BPF_F_RDONLY_PROG | BPF_F_RDONLY_MAPPING`, freeze userspace writes (and let
`ekcfi.ko` write-protect the map's backing pages on attach), and verify the
whole installed set. They never learn misses. `observe` uses the separately
compiled
`dynamic_observe.o` (also built by `dynamic-cfg`), with per-CPU/phase counters
and an unlearned-edge map, even without a portable audit. It reports would-deny
outcomes but allows execution. This replay finishes before benchmark timing.
`monitor` uses `dynamic_monitor.o`, compiled without config, stats, phase,
phase-stats or unlearned maps. It retains stack acquisition and the full-width
CFG lookup, but no callback counts, hit/miss counts, error counts, atomic
increments, map updates or events. It returns `EKCFI_RET_ALLOW` on every path, including
misses, capture errors and missing maps. `enforce` is a deprecated CLI alias
for this same nonblocking monitor, not an enforcement switch. Reports always
publish `enforcement_active=false`, `messages=false`, and
`policy_behavior="silent-nonblocking-monitor"`. The legacy `deny_decisions`
counter means **would-deny diagnostics**, never actual blocked calls.
`dynamic_enforce.o` is a byte-for-byte compatibility copy of the counter-free
monitor; the loader always selects `dynamic_monitor.o` for either CLI name.
Both object hashes are recorded in new snapshot provenance. Rebuild isolated
artifacts and retrain rather than reusing an old counted monitor.
Strict same-boot `observe` also accepts `--estimated-workload-seconds` with
`--seconds 0` for full-workload validation margins, without a portable audit;
all ordinary boot/module identity checks remain mandatory.
Native helper-mock tests execute the production policy body to verify
learn/repeat/racing insertion, overflow/allocation failure, capture failure,
learned allow, unlearned target/parent allow, missing diagnostic maps, diagnostic
counts, and counter-free monitor stack/edge lookups without updates or messages.

`valid` and `measurement_valid` describe measurement integrity. Learning and
OBSERVE require activity and no capture/map errors; OBSERVE misses alone do not
invalidate replay. Production instead checks workload completion, clean teardown,
provenance and the entire immutable CFG before/after. It reports
`accounting_enabled=false`, `counters=null`, and
`coverage_complete_for_observed_callbacks=null`, never fabricated zero misses.
It cannot diagnose callback activity or stack failures and never writes a BPF
phase selector.
`unique_edges` is the frozen snapshot size, not a measured hit count.

The JSON snapshot includes a canonical SHA-256 checksum and provenance:
kernel/build/installed-image checksums and build ID, boot ID, module binary
checksum/build ID/load-instance inode/address, module topology, live address
anchors, System.map and patcher checksums, audited site-set identity, and both
new object checksums. Enforcement refuses any mismatch, including reboot or
module reload, even with `nokaslr`. Preserve the matching System.map as the
address-to-symbol identity mapping. These checks prevent accidental stale
reuse; they are not authentication against a malicious privileged operator.

Each invocation detaches its own BPF program and disables patches. Keep the
same module loaded between learn/check; remove **only that owned module**
afterwards and return the target to its stock kernel. No BPF maps are pinned.

## Full-workload learning with idle margins

Profiling here means **learning a new dynamic CFG**, not perf sampling or
enforcement/overhead benchmarking. Keep the learner attached over
`idle-pre -> foreground workload -> idle-post`, with each idle sleep equal
to 10% of the documented estimated workload duration:

```sh
sudo python3 tools/dynamic_cfg.py learn "${common[@]}" \
  --report learn.json --seconds 0 --estimated-workload-seconds 2100 \
  --phase-log phases.json -- /path/to/full-workload-command
```

The controller owns both sleeps; neither can occur outside recording.
It logs monotonic/wall-clock phase boundaries and directly samples live
per-CPU counters at boundaries. Live samples are not atomic snapshots:
do not interpret their differences as exact phase-isolated edge counts.
Only the quiesced final snapshot has exact, validated accounting.
Capture/map errors terminate the owned foreground process group and prevent
a successful CFG. Policies remain silent throughout.

For independent workloads in one exclusively owned module session, use a new
CFG/report/phase-log path per workload, the **same state directory**, and
`--reuse-clean-module` after the first successful session. This validates
the previous clean state and unchanged full provenance, enables the existing
patch table, and creates an empty learning map, rather than accumulating
the preceding workload's CFG. Do not reload the module between profiles.
Returning the target to stock invalidates the default strict replay identity.
The explicit OBSERVE-only verified-reboot operation below can reuse a matching
immutable kernel without retraining. Default same-boot guards are unchanged.

## Union independent snapshots

The offline `union` command validates every checksum, capture/accounting
invariant, full-width key, and **exact** provenance equality before merging:

```sh
python3 tools/dynamic_cfg.py union --cfg union.json --report union-report.json \
  lebench/cfg.json redis/cfg.json nginx/cfg.json kbuild/cfg.json
```

Duplicate contextual keys retain their summed observation counts; different
parents remain different keys. Capacity and uint64 per-edge count overflow are
errors. The output must be new. Its training counters are synthetic union
accounting, not measurements of one recording interval; the report preserves
source file checksums and totals. The union retains the original boot/module
identity and can be verified or observed only in that same clean session.
Ordinary union/verify/monitor still have no guard-bypass option.

## Explicit verified-reboot OBSERVE replay

`make -C ebpf dynamic-observe DYNAMIC_OUT=/new/observer-build ...` builds a
separate diagnostic object and native helper-mock test. Retain the original
`dynamic_learn.o`, `dynamic_monitor.o` and its `dynamic_enforce.o` compatibility
copy byte-for-byte in an isolated build
directory, and add this new `dynamic_observe.o` there. This object's return
paths **always allow**, including capture/map failures and even an incorrectly
configured mode. Its learned-edge map is program-read-only and frozen.

On a freshly booted, exclusively owned module, lock out module changes with
`echo 1 > /proc/sys/kernel/modules_disabled` (root; only reboot reverses it).
Then explicitly prepare a new derived snapshot:

```sh
sudo python3 tools/dynamic_cfg.py prepare-observe "${common[@]}" \
  --allow-verified-reboot --source-cfg archived-union.json \
  --kernel-config /path/to/existing/linux/.config \
  --expected-config-sha256 EXPECTED_CONFIG_SHA256 --report portable-audit.json
sudo python3 tools/dynamic_cfg.py observe "${common[@]}" \
  --portable-audit portable-audit.json --initialize-observe \
  --report smoke.json --seconds 3 -- uname -a
```

Here `common` must name a **new output CFG** and fresh state directory, not the
archived input. Subsequent observe invocations omit `--initialize-observe`.
There is no initial learning pass. Full workloads may use the same
`--seconds 0 --estimated-workload-seconds N --phase-log phases.json` margins
as learning, with `--portable-audit` required.

Preparation checks the full original snapshot, exact vmlinux, installed image,
kernel/module build IDs, module binary, original BPF objects, patcher, System.map,
live anchors, exact `nokaslr` command line and canonical instrumentation audit.
The explicitly supplied expected config digest must match both the build config
and installed config. The old schema did not record config digests: the caller
must obtain this value from trusted original build evidence, not infer it from
the current host. This guards accidental stale reuse, not malicious root.

Only a sole `ekcfi` module is supported. Every parent/caller must remain in
immutable `.text`, and every caller must be a canonical instrumented site.
Every callee must be in `.text`, except exactly one archived control edge:
`__x64_sys_ioctl+0xc07 -> proc_reg_unlocked_ioctl+0x47 -> ekcfi_ioctl+0`.
Its target is relocated using the identical module binary's symbol offset,
validated against the live symbol and module base. It is **not exempted**.
Any other module/outside-text edge, unsupported provenance field, mismatched
hash, unknown module or wrong live symbol is refused. Original/derived hashes,
provenance and the exact transformation are audited; the derived snapshot is
marked OBSERVE-only and cannot be used for ordinary fixed-monitor measurements
or unioned by the strict loader.
Every replay rechecks the audit, diagnostic-object hash and locked topology.

The separate `unlearned` map records every missed key and exact count, with
atomic race-safe insertions, four phase counts and bounded first PID/TID/comm
context. Misses never emit messages; counters and the miss map are the evidence.
Printk is diagnostic, never the source of complete miss identities.
Callbacks sample the phase selector once: lifecycle, pre-idle, workload or
post-idle. Quiesced phase counters and per-edge counts must sum exactly to the
global counters. Phase assignment includes background/controller activity
and is not attribution exclusively to the foreground process. Live boundary
samples remain non-atomic. Map/capture errors invalidate measurements.
`measurement_valid` distinguishes an error-free observation from
`coverage_complete_for_observed_callbacks`; misses can make the latter false
without invalidating measurement. Snapshot file/set hashes and cardinality
must remain identical before/after each workload. Reboot to remove the locked
owned module and restore stock; never attempt broad process cleanup.

## Coverage and security limits

The original module bypasses non-task contexts, PID0 idle, and recursive
callbacks. The original patcher covers only `vmlinux:.text`; init/exit sites,
assembly/uninstrumented calls, and dynamically loaded modules are not added.
The audit reports sites outside `.text` explicitly. Counters cover **every
eligible dispatched callback**, not every kernel indirect call. Eliminating
these original hook/instrumentation exclusions requires separate kernel/module
work and is not claimed here. Userspace indirect calls are not covered.

A once-observed training set is **not a sound static full CFG** and can miss
legitimate edges outside training, even during idle or the same nominal
workload. These monitors never reject those edges and offer no security
enforcement guarantee. Validate counters, frozen maps and provenance before
benchmarking; trace-message counts are not policy-validation evidence.
