#include <linux/bpf.h>

#include <bpf_helpers.h>

#include <ekcfi.h>

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 262144); // config B vmlinux has ~123k functions
	__uint(map_flags, BPF_F_RDONLY_MAPPING);
	__type(key, __u32);
	__type(value, __u8);
} fn_entries_map SEC(".maps");

SEC("tracepoint/ekcfi/ekcfi_check")
int ebpf_ekcfi_check(struct ekcfi_ctx *ctx)
{
	__u32 callee_key;

	// Extract lower 32 bits of callee address
	callee_key = (__u32)(ctx->callee & 0xFFFFFFFF);

	if (callee_key >= 0xC0000000) {
		return EKCFI_RET_ALLOW;
	}

	// Check if callee is in the valid function entries
	if (bpf_map_lookup_elem(&fn_entries_map, &callee_key)) {
		return EKCFI_RET_ALLOW;
	}

	// Invalid call - not a function entry point
	return EKCFI_RET_ALLOW;
}

char _license[] SEC("license") = "GPL";
