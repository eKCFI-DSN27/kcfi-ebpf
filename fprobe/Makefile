CC = gcc
CXX = g++
CLANG ?= clang
LLVM_STRIP ?= llvm-strip

LINUX_USR ?= $(abspath ../linux/usr/include)
LIBBPF_INC_PATH ?= $(abspath ../linux/tools/lib/bpf)
LIBBPF_PATH ?= $(abspath ../linux/tools/bpf/resolve_btfids/libbpf)
LIBBPFDEF_PATH ?= $(abspath ../linux/tools/bpf/resolve_btfids/libbpf/include/bpf)

CFLAGS += -I${LINUX_USR} -I${LIBBPF_INC_PATH}
CFLAGS += -pipe -O2 -march=native -std=gnu11

CXXFLAGS += -I${LINUX_USR} -I${LIBBPF_INC_PATH}
CXXFLAGS += -pipe -O2 -march=native -std=gnu++17

LDFLAGS += -Wl,-O1 -Wl,--as-needed
LDFLAGS += -L${LIBBPF_PATH} -l:libbpf.a -lelf -lz

BPF_CFLAGS += -I${LINUX_USR} -I${LIBBPF_INC_PATH} -I${LIBBPFDEF_PATH}
BPF_CFLAGS += -D__EBPF__ -target bpf -O2 -g -fno-stack-protector

.PHONY: clean

all: fprobe_test fprobe_test_kern.o

fprobe_test: fprobe_test_user.c fprobe.inc
	${CC} ${CFLAGS} -o $@ $< ${LDFLAGS}

fprobe_test_kern.o: fprobe_test_kern.c
	${CLANG} ${BPF_CFLAGS} -c $< -o - | ${LLVM_STRIP} -g -o $@ -

fprobe.inc:
	python3 gen_fprobe_syms.py

clean:
	rm -rf fprobe_test fprobe_test_kern.o fprobe.inc
