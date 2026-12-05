CC = gcc
CXX = g++
CLANG ?= clang
LLVM_STRIP ?= llvm-strip

LINUX_USR ?= $(abspath ../linux/usr/include)
LIBBPF_PATH ?= $(abspath ../linux/tools/lib/bpf)
LIBBPFDEF_PATH ?= $(abspath ../linux/tools/bpf/resolve_btfids/libbpf/include/bpf)

CFLAGS += -I${LINUX_USR} -I${LIBBPF_PATH}
CFLAGS += -pipe -O2 -march=native -std=gnu11

CXXFLAGS += -I${LINUX_USR} -I${LIBBPF_PATH}
CXXFLAGS += -pipe -O2 -march=native -std=gnu++17

LDFLAGS += -Wl,-O1 -Wl,--as-needed
LDFLAGS += -L${LIBBPF_PATH} -l:libbpf.a -lelf -lz

BPF_CFLAGS += -I${LINUX_USR} -I${LIBBPF_PATH} -I${LIBBPFDEF_PATH}
BPF_CFLAGS += -D__EBPF__ -target bpf -O2 -g -fno-stack-protector

.PHONY: clean

all: test test_kern.o

test: test_user.c kprobe_addrs.inc
	${CC} ${CFLAGS} -o $@ $< ${LDFLAGS}

test_kern.o: test_kern.c
	${CLANG} ${BPF_CFLAGS} -c $< -o - | ${LLVM_STRIP} -g -o $@ -

clean:
	rm -rf test test_kern.o
