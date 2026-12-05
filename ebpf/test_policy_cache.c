/* Exercise the exact CFG callback, including lookup retention when uncached. */
#include <assert.h>
#include <linux/bpf.h>
#include <bpf_helpers.h>
#include <ekcfi.h>

/* Stock headers suffice: native mocks never create maps or use map flags. */
#ifndef BPF_F_RDONLY_MAPPING
#define BPF_F_RDONLY_MAPPING 0
#endif

static void *lookup(void *map, const void *key);
#define bpf_map_lookup_elem lookup
#include "policy_kern.c"

static unsigned edge_lookups, cache_lookups;
static int allowed = 1;
static __u8 value;
#if EKCFI_POLICY_CACHE
static struct cache_slot cached;
static int missing_slot;
#endif

static void *lookup(void *map, const void *key)
{
	(void)key;
	if (map == &edge_map) {
		edge_lookups++;
		return allowed ? &value : 0;
	}
#if EKCFI_POLICY_CACHE
	assert(map == &cache_map);
	cache_lookups++;
	return missing_slot ? 0 : &cached;
#else
	assert(0 && "cache-off must only look up edge_map");
	return 0;
#endif
}

int main(void)
{
	struct ekcfi_ctx ctx = {.caller = 0xffffffff81000001ULL,
				.callee = 0xffffffff81000002ULL};
	assert(ebpf_ekcfi_check(&ctx) == EKCFI_RET_ALLOW);
	assert(ebpf_ekcfi_check(&ctx) == EKCFI_RET_ALLOW);
#if EKCFI_POLICY_CACHE
	assert(edge_lookups == 1 && cache_lookups == 2);
#else
	assert(edge_lookups == 2 && cache_lookups == 0);
#endif
	unsigned before = edge_lookups;
	ctx.callee++;
	allowed = 0;
	assert(ebpf_ekcfi_check(&ctx) == EKCFI_RET_ALLOW);
	assert(ebpf_ekcfi_check(&ctx) == EKCFI_RET_ALLOW);
	assert(edge_lookups == before + 2);
#if EKCFI_POLICY_CACHE
	missing_slot = 1;
	allowed = 1;
	before = edge_lookups;
	assert(ebpf_ekcfi_check(&ctx) == EKCFI_RET_ALLOW);
	assert(ebpf_ekcfi_check(&ctx) == EKCFI_RET_ALLOW);
	assert(edge_lookups == before + 2);
#endif
	return 0;
}
