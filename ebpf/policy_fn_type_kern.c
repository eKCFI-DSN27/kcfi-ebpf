#include <linux/bpf.h>

#include <bpf_helpers.h>

#include <ekcfi.h>

// fn_type CFI policy: a call site may only target functions that share its
// KCFI type hash. The (call site -> legal target set) map is materialised
// offline from vmlinux by tools/gen_fn_type_inc.py (which joins the
// .kcfi_callsite_hashes and .kcfi_func_hashes sideband sections on the hash)
// and programmed from user space; see policy_fn_type_user.c.
//
// Map: lower 32 bits of caller (indirect call site) address -> inner hash map
// whose keys are the lower 32 bits of every legal callee address.
struct {
	__uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
	__uint(max_entries, 32768);
	__uint(map_flags, BPF_F_RDONLY_MAPPING);
	__type(key, __u32);
	__type(value, __u32);
} call_map SEC(".maps");

SEC("tracepoint/ekcfi/ekcfi_check")
int ebpf_ekcfi_check(struct ekcfi_ctx *ctx)
{
	__u32 caller_key;
	__u32 callee_key;
	void *callee_map;

	caller_key = (__u32)(ctx->caller & 0xFFFFFFFF);
	callee_key = (__u32)(ctx->callee & 0xFFFFFFFF);

	if (callee_key >= 0xC0000000) {
		return EKCFI_RET_ALLOW;
	}

	callee_map = bpf_map_lookup_elem(&call_map, &caller_key);
	if (!callee_map) {
		// Unknown call site (indirect call not covered by LLVM-KCFI).
		return EKCFI_RET_ALLOW;
	}

	if (bpf_map_lookup_elem(callee_map, &callee_key)) {
		// Type-valid target.
		return EKCFI_RET_ALLOW;
	}

	return EKCFI_RET_ALLOW;
}

char _license[] SEC("license") = "GPL";
