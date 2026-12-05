#include <linux/bpf.h>

#include <bpf_helpers.h>

#include <ekcfi.h>

#ifndef EKCFI_POLICY_CACHE
#define EKCFI_POLICY_CACHE 0
#endif
#if EKCFI_POLICY_CACHE != 0 && EKCFI_POLICY_CACHE != 1
#error "EKCFI_POLICY_CACHE must be 0 or 1"
#endif

// One flat map of allowed edges, keyed by (caller low 32 << 32) | callee low 32.
// max_entries is set by policy_user to the number of edges.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__uint(map_flags, BPF_F_RDONLY_MAPPING);
	__type(key, __u64);
	__type(value, __u8);
} edge_map SEC(".maps");

#if EKCFI_POLICY_CACHE
// Per-site inline cache, in BPF so the kernel module stays policy-agnostic:
// remember the last allowed (caller -> callee) pair, direct-mapped by a hash
// of the caller.  A hit skips the edge_map lookup.  For a CFG policy the key
// is exactly (caller, callee) -- same as edge_map -- so a hit is as sound as
// the full lookup (no context dropped).
struct cache_slot {
	__u64 caller;
	__u64 callee;
};

#define EKCFI_CACHE_BITS 17

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1 << EKCFI_CACHE_BITS);
	__type(key, __u32);
	__type(value, struct cache_slot);
} cache_map SEC(".maps");

static __always_inline __u32 ekcfi_cache_idx(__u64 caller)
{
	return (__u32)((caller * 0x9E3779B97F4A7C15ULL) >> (64 - EKCFI_CACHE_BITS));
}
#endif

SEC("tracepoint/ekcfi/ekcfi_check")
int ebpf_ekcfi_check(struct ekcfi_ctx *ctx)
{
#if EKCFI_POLICY_CACHE
	__u32 idx = ekcfi_cache_idx(ctx->caller);
	struct cache_slot *slot = bpf_map_lookup_elem(&cache_map, &idx);

	if (slot && slot->caller == ctx->caller && slot->callee == ctx->callee)
		return EKCFI_RET_ALLOW;			// cache hit: skip edge_map
#endif

	__u64 key = (ctx->caller << 32) | (ctx->callee & 0xFFFFFFFF);
	if (bpf_map_lookup_elem(&edge_map, &key)) {
#if EKCFI_POLICY_CACHE
		if (slot) {				// fill on allow
			slot->caller = ctx->caller;
			slot->callee = ctx->callee;
		}
#endif
		return EKCFI_RET_ALLOW;
	}

	// Unknown callsite or invalid call: silent, nonblocking overhead monitor.
	return EKCFI_RET_ALLOW;
}

char _license[] SEC("license") = "GPL";
