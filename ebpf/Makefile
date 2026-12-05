CC = $(EKCFI_WORKDIR)/kcfi-ebpf/llvm-project/build/bin/clang
CXX = $(EKCFI_WORKDIR)/kcfi-ebpf/llvm-project/build/bin/clang++
LLVM_STRIP = $(EKCFI_WORKDIR)/kcfi-ebpf/llvm-project/build/bin/llvm-strip

PARSE_TRACE = $(EKCFI_WORKDIR)/kcfi-ebpf/parse_trace/target/release/parse_trace

FN_ENTRIES_SCRIPT ?= $(EKCFI_WORKDIR)/kcfi-ebpf/tools/gen_fn_entries.py
FN_ENTRIES_INPUT ?= $(EKCFI_WORKDIR)/kcfi-ebpf/linux/vmlinux

FN_TYPE_INC_SCRIPT ?= $(EKCFI_WORKDIR)/kcfi-ebpf/tools/gen_fn_type_inc.py
FN_TYPE_VMLINUX ?= $(EKCFI_WORKDIR)/kcfi-ebpf/linux/vmlinux

LINUX_DIR = $(EKCFI_WORKDIR)/kcfi-ebpf/linux
LINUX_USR_INCLUDE = $(LINUX_DIR)/usr/include
LIBBPF_PATH = $(LINUX_DIR)/tools/lib/bpf
LIBBPFDEF_PATH = $(LINUX_DIR)/tools/bpf/resolve_btfids/libbpf/include/bpf

MOD_PATH = $(EKCFI_WORKDIR)/kcfi-ebpf/mod

CFLAGS += -I${LINUX_USR_INCLUDE} -I${LIBBPF_PATH} -I${MOD_PATH}
CFLAGS += -pipe -O2 -march=native -std=gnu11

CXXFLAGS += -I${LINUX_USR_INCLUDE} -I${LIBBPF_PATH} -I${MOD_PATH}
CXXFLAGS += -pipe -O2 -march=native -std=gnu++17

LDFLAGS += -Wl,-O1 -Wl,--as-needed
LDFLAGS += -L${LIBBPF_PATH} -l:libbpf.a -lelf -lz

BPF_CFLAGS += -I${LINUX_USR_INCLUDE} -I${LIBBPF_PATH} -I${LIBBPFDEF_PATH} -I${MOD_PATH}
BPF_CFLAGS += -D__EBPF__ -target bpf -O2 -g -fno-stack-protector

POLICY_CACHE ?= off
ifneq ($(POLICY_CACHE),off)
ifneq ($(POLICY_CACHE),on)
$(error POLICY_CACHE must be off or on)
endif
endif
POLICY_CACHE_DEFINE = $(if $(filter on,$(POLICY_CACHE)),1,0)

.DEFAULT_GOAL := all
.PHONY: all clean cleandata

all: trace_user trace_kern.o \
	policy_user policy_kern.o \
	policy_fentry_user policy_fentry_kern.o \
	policy_fn_type_user policy_fn_type_kern.o

clean:
	rm -rf trace_user trace_kern.o \
		policy_user policy_kern.o \
		policy_fentry_user policy_fentry_kern.o \
			policy_fn_type_user policy_fn_type_kern.o \
		policy_kern.o.cache.json \
		traces.inc

# Put them here separately as they cannot be regenerated as easy as by
# running "make all".
cleandata:
	rm -rf trace_data.txt fn_entries.txt

# Opt-in; never rebuild or overwrite an existing policy or kernel.
DYNAMIC_OUT ?=
DYNAMIC_CC ?= $(CC)
.PHONY: dynamic-cfg
dynamic-cfg:
	@test -n "$(DYNAMIC_OUT)" || { echo "Set DYNAMIC_OUT to a NEW isolated directory"; exit 1; }
	@test ! -e "$(DYNAMIC_OUT)" || { echo "DYNAMIC_OUT already exists"; exit 1; }
	mkdir -p "$(DYNAMIC_OUT)"
	$(DYNAMIC_CC) -target bpf -O2 -g -fno-stack-protector -I/usr/include/$(shell uname -m)-linux-gnu -I/usr/include/bpf -I$(MOD_PATH) -DDYNAMIC_LEARN_BUILD -c policy_dynamic_kern.c -o "$(DYNAMIC_OUT)/dynamic_learn.o"
	$(DYNAMIC_CC) -target bpf -O2 -g -fno-stack-protector -I/usr/include/$(shell uname -m)-linux-gnu -I/usr/include/bpf -I$(MOD_PATH) -c policy_dynamic_kern.c -o "$(DYNAMIC_OUT)/dynamic_monitor.o"
	cp "$(DYNAMIC_OUT)/dynamic_monitor.o" "$(DYNAMIC_OUT)/dynamic_enforce.o"
	$(DYNAMIC_CC) -target bpf -O2 -g -fno-stack-protector -I/usr/include/$(shell uname -m)-linux-gnu -I/usr/include/bpf -I$(MOD_PATH) -DDYNAMIC_OBSERVE_BUILD -c policy_dynamic_kern.c -o "$(DYNAMIC_OUT)/dynamic_observe.o"
	$(DYNAMIC_CC) -Wall -Wextra -Werror test_dynamic_action.c -o "$(DYNAMIC_OUT)/test_dynamic_action"
	"$(DYNAMIC_OUT)/test_dynamic_action"
	$(DYNAMIC_CC) -O2 -Wall -Wextra -Werror -Wno-unused-function -I/usr/include/bpf -I$(MOD_PATH) -DDYNAMIC_LEARN_BUILD test_dynamic_policy.c -o "$(DYNAMIC_OUT)/test_dynamic_learn"
	$(DYNAMIC_CC) -O2 -Wall -Wextra -Werror -Wno-unused-function -I/usr/include/bpf -I$(MOD_PATH) test_dynamic_policy.c -o "$(DYNAMIC_OUT)/test_dynamic_enforce"
	$(DYNAMIC_CC) -O2 -Wall -Wextra -Werror -Wno-unused-function -I/usr/include/bpf -I$(MOD_PATH) -DDYNAMIC_OBSERVE_BUILD test_dynamic_policy.c -o "$(DYNAMIC_OUT)/test_dynamic_observe"
	"$(DYNAMIC_OUT)/test_dynamic_learn"
	"$(DYNAMIC_OUT)/test_dynamic_enforce"
	"$(DYNAMIC_OUT)/test_dynamic_observe"

.PHONY: dynamic-observe
dynamic-observe:
	@test -n "$(DYNAMIC_OUT)" && test ! -e "$(DYNAMIC_OUT)" || { echo "Set a NEW DYNAMIC_OUT"; exit 1; }
	mkdir -p "$(DYNAMIC_OUT)"
	$(DYNAMIC_CC) -target bpf -O2 -g -fno-stack-protector -I/usr/include/$(shell uname -m)-linux-gnu -I/usr/include/bpf -I$(MOD_PATH) -DDYNAMIC_OBSERVE_BUILD -c policy_dynamic_kern.c -o "$(DYNAMIC_OUT)/dynamic_observe.o"
	$(DYNAMIC_CC) -O2 -Wall -Wextra -Werror -Wno-unused-function -I/usr/include/bpf -I$(MOD_PATH) -DDYNAMIC_OBSERVE_BUILD test_dynamic_policy.c -o "$(DYNAMIC_OUT)/test_dynamic_observe"
	"$(DYNAMIC_OUT)/test_dynamic_observe"

#
# BPF programs
#

trace_user: trace_user.c
	${CC} ${CFLAGS} -o $@ $< ${LDFLAGS}

trace_kern.o: trace_kern.c
	${CC} ${BPF_CFLAGS} -c $< -o - | ${LLVM_STRIP} -g -o $@ -

policy_user: policy_user.c traces.inc
	${CC} ${CFLAGS} -o $@ $< ${LDFLAGS}

# Always rebuild this small object: switching flags must never reuse a cached
# variant. The hash-bound sidecar travels with staged objects.
.PHONY: force-policy-cache
force-policy-cache:

policy_kern.o: policy_kern.c traces.inc force-policy-cache
	rm -f $@.cache.json
	${CC} ${BPF_CFLAGS} -UEKCFI_POLICY_CACHE -DEKCFI_POLICY_CACHE=$(POLICY_CACHE_DEFINE) -c $< -o $@
	${LLVM_STRIP} -g $@
	python3 ../tools/policy_cache.py --write --mode $(POLICY_CACHE) $@

policy_fentry_user: policy_fentry_user.c
	${CC} ${CFLAGS} -o $@ $< ${LDFLAGS}

policy_fentry_kern.o: policy_fentry_kern.c
	${CC} ${BPF_CFLAGS} -c $< -o - | ${LLVM_STRIP} -g -o $@ -

policy_fn_type_user: policy_fn_type_user.c fn_type.inc
	${CC} ${CFLAGS} -o $@ $< ${LDFLAGS}

policy_fn_type_kern.o: policy_fn_type_kern.c fn_type.inc
	${CC} ${BPF_CFLAGS} -c $< -o - | ${LLVM_STRIP} -g -o $@ -

#
# Trace include files
#

traces.inc: trace_data.txt
	${PARSE_TRACE} -m generate-inc ../linux/System.map trace_data.txt uname

# Always rebuild and avoid "make: 'fn_type.inc' is up to date.". We need it
# because we don't properly write dependencies for this target. Maybe it should
# never be in a Makefile but let's live with it for now.
.PHONY: fn_type.inc

# fn_type policy: extracted offline from vmlinux's eKCFI sideband sections by
# joining .kcfi_callsite_hashes against .kcfi_func_hashes on the type hash.
fn_type.inc:
	python3 $(FN_TYPE_INC_SCRIPT) $(FN_TYPE_VMLINUX) --output $@

# If it exists, do nothing; otherwise create an empty file.
# This makes "make all" always runnable even before actually collecting the trace.
trace_data.txt:
	touch $@

# Always rebuild and avoid "make: 'fn_entries.txt' is up to date.". We need it
# because we don't properly write dependencies for this target. Maybe it should
# never be in a Makefile but let's live with it for now.
.PHONY: fn_entries.txt

fn_entries.txt:
	python3 ${FN_ENTRIES_SCRIPT} ${FN_ENTRIES_INPUT} --output $@

.PHONY: test-policy-cache
test-policy-cache:
	@test -n "$(POLICY_TEST_OUT)" && test ! -e "$(POLICY_TEST_OUT)" || { echo "Set a NEW POLICY_TEST_OUT"; exit 1; }
	mkdir -p "$(POLICY_TEST_OUT)"
	$(CC) $(CFLAGS) -I/usr/include/bpf -Wall -Wextra -Werror -DEKCFI_POLICY_CACHE=0 test_policy_cache.c -o "$(POLICY_TEST_OUT)/cache-off"
	$(CC) $(CFLAGS) -I/usr/include/bpf -Wall -Wextra -Werror -DEKCFI_POLICY_CACHE=1 test_policy_cache.c -o "$(POLICY_TEST_OUT)/cache-on"
	"$(POLICY_TEST_OUT)/cache-off"
	"$(POLICY_TEST_OUT)/cache-on"
