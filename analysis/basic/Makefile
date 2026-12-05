LLVM_BIN ?= $(EKCFI_WORKDIR)/kcfi-ebpf/llvm-project/build/bin

link-evidence: link-evidence.cpp
	$(LLVM_BIN)/clang++ $$($(LLVM_BIN)/llvm-config --cxxflags) $< -o $@ \
		$$($(LLVM_BIN)/llvm-config --ldflags --libs debuginfodwarf object bitreader --system-libs) -lcrypto
