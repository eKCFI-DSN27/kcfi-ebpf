#include <linux/bpf.h>
#include <bpf_helpers.h>
#include <ekcfi.h>
#include "policy_dynamic.h"

#ifndef BPF_F_RDONLY_MAPPING
/* Matches kcfi-ebpf-kernel include/uapi/linux/bpf.h for standalone builds. */
#define BPF_F_RDONLY_MAPPING (1U << 13)
#endif

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, DYNAMIC_CAPACITY);
#ifndef DYNAMIC_LEARN_BUILD
	__uint(map_flags, BPF_F_RDONLY_PROG | BPF_F_RDONLY_MAPPING);
#endif
	__type(key, struct dynamic_edge);
	__type(value, __u64);
} edges SEC(".maps");

#if defined(DYNAMIC_LEARN_BUILD) || defined(DYNAMIC_OBSERVE_BUILD)
#define DYNAMIC_ACCOUNTING_BUILD
#endif

#ifdef DYNAMIC_ACCOUNTING_BUILD
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(map_flags, BPF_F_RDONLY_PROG);
	__type(key, __u32);
	__type(value, struct dynamic_config);
} config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct dynamic_stats);
} stats SEC(".maps");

#ifdef DYNAMIC_OBSERVE_BUILD
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} phase SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, struct dynamic_stats);
} phase_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, DYNAMIC_CAPACITY);
	__type(key, struct dynamic_edge);
	__type(value, struct dynamic_miss);
} unlearned SEC(".maps");

static __always_inline void count_miss_phase(struct dynamic_miss *miss, __u32 id)
{
	/* Constant offsets also support older verifiers that lose spilled bounds. */
	switch (id) {
	case 1: __sync_fetch_and_add(&miss->phase_counts[1], 1); break;
	case 2: __sync_fetch_and_add(&miss->phase_counts[2], 1); break;
	case 3: __sync_fetch_and_add(&miss->phase_counts[3], 1); break;
	default: __sync_fetch_and_add(&miss->phase_counts[0], 1); break;
	}
}

#define COUNT(field) ({ __sync_fetch_and_add(&ps->field, 1); \
		       __sync_fetch_and_add(&s->field, 1); })
#else
#define COUNT(field) __sync_fetch_and_add(&s->field, 1)
#endif
#else
#define COUNT(field) ((void)0)
#endif

SEC("tracepoint/ekcfi/ekcfi_check")
int dynamic_check(struct ekcfi_ctx *ctx)
{
#ifdef DYNAMIC_ACCOUNTING_BUILD
	__u32 zero = 0;
	struct dynamic_config *cfg = bpf_map_lookup_elem(&config, &zero);
	struct dynamic_stats *s = bpf_map_lookup_elem(&stats, &zero);
#endif
	struct dynamic_edge edge = {};
	__u64 stack[2] = {};
	__u64 *seen;
	long size;

#ifdef DYNAMIC_ACCOUNTING_BUILD
	if (!s || !cfg)
		return EKCFI_RET_ALLOW;
#endif
#ifdef DYNAMIC_OBSERVE_BUILD
	__u32 *phase_value = bpf_map_lookup_elem(&phase, &zero);
	__u32 phase_id = phase_value ? *phase_value : 0;
	if (phase_id > 3)
		phase_id = 0;
	struct dynamic_stats *ps = bpf_map_lookup_elem(&phase_stats, &phase_id);
	if (!ps)
		return EKCFI_RET_ALLOW;
#endif
	COUNT(calls);
	edge.caller = ctx->caller;
	edge.callee = ctx->callee;
	/* Callsite granularity: skip three, use stack[1]. */
	size = bpf_get_stack(ctx, stack, sizeof(stack), 3);
	if (size != (long)sizeof(stack) || !stack[1] || !edge.caller || !edge.callee) {
		COUNT(stack_errors);
#ifdef DYNAMIC_ACCOUNTING_BUILD
		if (cfg->mode != DYNAMIC_LEARN)
			COUNT(deny_decisions);
#endif
		return EKCFI_RET_ALLOW;
	}
	edge.parent = stack[1];
	seen = bpf_map_lookup_elem(&edges, &edge);
#ifdef DYNAMIC_LEARN_BUILD
	if (seen) {
		__sync_fetch_and_add(seen, 1);
		COUNT(existing);
		return EKCFI_RET_ALLOW;
	}
	__u64 one = 1;
	long err = bpf_map_update_elem(&edges, &edge, &one, BPF_NOEXIST);
	if (!err) {
		COUNT(learned);
		return EKCFI_RET_ALLOW;
	}
	/* Another CPU may have inserted this edge between lookup and update. */
	if (err == -17) {
		seen = bpf_map_lookup_elem(&edges, &edge);
		if (seen) {
			__sync_fetch_and_add(seen, 1);
			COUNT(existing);
			return EKCFI_RET_ALLOW;
		}
	}
	COUNT(update_errors);
	return EKCFI_RET_ALLOW;
#else
	if (seen) {
		COUNT(hits);
		return EKCFI_RET_ALLOW;
	}
	COUNT(misses);
	COUNT(deny_decisions);
#ifdef DYNAMIC_OBSERVE_BUILD
	struct dynamic_miss *miss = bpf_map_lookup_elem(&unlearned, &edge);
	if (miss) {
		__sync_fetch_and_add(&miss->count, 1);
		count_miss_phase(miss, phase_id);
		return EKCFI_RET_ALLOW;
	}
	struct dynamic_miss first = {
		.count = 1,
		.first_pid_tgid = bpf_get_current_pid_tgid(),
		.first_ns = bpf_ktime_get_ns(),
	};
	bpf_get_current_comm(first.comm, sizeof(first.comm));
	first.phase_counts[0] = phase_id == 0;
	first.phase_counts[1] = phase_id == 1;
	first.phase_counts[2] = phase_id == 2;
	first.phase_counts[3] = phase_id == 3;
	long err = bpf_map_update_elem(&unlearned, &edge, &first, BPF_NOEXIST);
	if (err) {
		if (err == -17) {
			miss = bpf_map_lookup_elem(&unlearned, &edge);
			if (miss) {
				__sync_fetch_and_add(&miss->count, 1);
				count_miss_phase(miss, phase_id);
				return EKCFI_RET_ALLOW;
			}
		}
		COUNT(update_errors);
	}
#endif
	return EKCFI_RET_ALLOW;
#endif
}

char _license[] SEC("license") = "GPL";
