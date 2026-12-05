CC = gcc
CXX = g++
CLANG ?= clang
LLVM_STRIP ?= llvm-strip

LINUX_USR ?= $(abspath ../linux/usr/include)
LIBBPF_PATH ?= $(abspath ../linux/tools/lib/bpf)
LIBBPFDEF_PATH ?= $(abspath ../linux/tools/bpf/resolve_btfids/libbpf/include/bpf)

CFLAGS += -I${LINUX_USR} -I${LIBBPF_PATH}
CFLAGS += -pipe -O2 -march=native -std=gnu11

LDFLAGS += -Wl,-O1 -Wl,--as-needed
LDFLAGS += -L${LIBBPF_PATH} -l:libbpf.a -lelf -lz

BPF_CFLAGS += -I${LINUX_USR} -I${LIBBPF_PATH} -I${LIBBPFDEF_PATH}
BPF_CFLAGS += -D__EBPF__ -target bpf -O2 -g -fno-stack-protector

.PHONY: clean

all: test test-opt test_kern.o test-opt_kern.o event-trigger

test: test_user.c
	${CC} ${CFLAGS} -o $@ $< ${LDFLAGS}

test-opt: test_user.c
	${CC} -DNOP_OPT ${CFLAGS} -o $@ $< ${LDFLAGS}

event-trigger: event-trigger.c
	${CC} ${CFLAGS} -o $@ $< ${LDFLAGS}

test_kern.o: test_kern.c
	${CLANG} ${BPF_CFLAGS} -c $< -o - | ${LLVM_STRIP} -g -o $@ -

test-opt_kern.o: test_kern.c
	${CLANG} -DNOP_OPT ${BPF_CFLAGS} -c $< -o - | ${LLVM_STRIP} -g -o $@ -

clean:
	rm -rf test test-opt test_kern.o test-opt_kern.o event-trigger
