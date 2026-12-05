LLVM_PROJECT = $(EKCFI_WORKDIR)/kcfi-ebpf/llvm-project
LLVM_BUILD_BIN = $(LLVM_PROJECT)/build/bin

CXX := $(LLVM_BUILD_BIN)/clang++
CXXFLAGS = $(shell $(LLVM_BUILD_BIN)/llvm-config --cxxflags)
LDFLAGS = $(shell $(LLVM_BUILD_BIN)/llvm-config --ldflags --system-libs --libs all)

all: kallgraph-postprocess

kallgraph-postprocess: kallgraph-postprocess.cpp
	$(CXX) $(CXXFLAGS) kallgraph-postprocess.cpp -o kallgraph-postprocess $(LDFLAGS)

clean:
	rm -f kallgraph-postprocess
