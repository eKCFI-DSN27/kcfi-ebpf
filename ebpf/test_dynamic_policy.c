/* Run the production policy body with controlled helper failures and edges. */
#include <assert.h>
#include <errno.h>
#include <string.h>
#include <linux/bpf.h>
#include <bpf_helpers.h>
#include <ekcfi.h>

static void *lookup(void *map, const void *key);
static long update(void *map, const void *key, const void *value, __u64 flags);
static long get_stack(void *ctx, void *buf, __u32 size, __u64 flags);
static int print_message(const char *format, ...);
#ifdef DYNAMIC_OBSERVE_BUILD
static __u64 test_pid(void) { return 123ULL << 32 | 124; }
static __u64 test_time(void) { return 100; }
static long test_comm(void *buf, __u32 size) { strncpy(buf, "benign", size); return 0; }
#define bpf_get_current_pid_tgid test_pid
#define bpf_ktime_get_ns test_time
#define bpf_get_current_comm test_comm
#endif

#undef bpf_printk
#define bpf_map_lookup_elem lookup
#define bpf_map_update_elem update
#define bpf_get_stack get_stack
#define bpf_printk print_message
#include "policy_dynamic_kern.c"

#ifndef DYNAMIC_LEARN_BUILD
_Static_assert(sizeof(*edges.map_flags) / sizeof(**edges.map_flags) ==
		       (BPF_F_RDONLY_PROG | BPF_F_RDONLY_MAPPING),
	       "non-learning edges map must set BPF_F_RDONLY_PROG | BPF_F_RDONLY_MAPPING");
#endif

#ifdef DYNAMIC_ACCOUNTING_BUILD
static struct dynamic_config test_config;
static struct dynamic_stats test_stats;
static int missing_config, missing_stats;
#endif
static struct dynamic_edge keys[2];
static __u64 values[2];
static unsigned entries;
static unsigned message_count;
static unsigned edge_lookups, stack_captures, updates;
static int injected_error;
static long stack_size = 16;
static __u64 parent = 0xffffffff81100000ULL;
#ifdef DYNAMIC_OBSERVE_BUILD
static __u32 test_phase;
static struct dynamic_stats test_phases[4];
static struct dynamic_edge miss_keys[2];
static struct dynamic_miss miss_values[2];
static unsigned miss_entries;
#endif

static void *lookup(void *map, const void *key)
{
#ifdef DYNAMIC_ACCOUNTING_BUILD
	if (map == &config)
		return missing_config ? NULL : &test_config;
	if (map == &stats)
		return missing_stats ? NULL : &test_stats;
#endif
#ifdef DYNAMIC_OBSERVE_BUILD
	if (map == &phase)
		return &test_phase;
	if (map == &phase_stats)
		return &test_phases[*(const __u32 *)key];
	if (map == &unlearned) {
		for (unsigned i = 0; i < miss_entries; i++)
			if (!memcmp(key, &miss_keys[i], sizeof(miss_keys[i])))
				return &miss_values[i];
		return NULL;
	}
#endif
	assert(map == &edges);
	edge_lookups++;
	for (unsigned i = 0; i < entries; i++)
		if (!memcmp(key, &keys[i], sizeof(keys[i])))
			return &values[i];
	return NULL;
}

static long update(void *map, const void *key, const void *value, __u64 flags)
{
	updates++;
#ifdef DYNAMIC_OBSERVE_BUILD
	assert(map == &unlearned && flags == BPF_NOEXIST);
	if (injected_error && injected_error != -EEXIST)
		return injected_error;
	if (miss_entries == 2)
		return -ENOSPC;
	miss_keys[miss_entries] = *(const struct dynamic_edge *)key;
	miss_values[miss_entries++] = *(const struct dynamic_miss *)value;
	return injected_error;
#else
	assert(map == &edges && flags == BPF_NOEXIST);
	if (injected_error && injected_error != -EEXIST)
		return injected_error;
	if (entries == 2)
		return -ENOSPC;
	keys[entries] = *(const struct dynamic_edge *)key;
	values[entries++] = *(const __u64 *)value;
	return injected_error;
#endif
}

static long get_stack(void *ctx, void *buf, __u32 size, __u64 flags)
{
	(void)ctx;
	stack_captures++;
	assert(size == 16 && flags == 3);
	((__u64 *)buf)[1] = parent;
	return stack_size;
}

static int print_message(const char *format, ...)
{
	(void)format;
	message_count++;
	return 0;
}

int main(void)
{
	struct ekcfi_ctx ctx = { .caller = 0xffffffff81200000ULL,
				.callee = 0xffffffff81300000ULL };
#ifdef DYNAMIC_ACCOUNTING_BUILD
	test_config.messages = 1;
#endif
#ifdef DYNAMIC_LEARN_BUILD
	test_config.mode = DYNAMIC_LEARN;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	assert(entries == 1 && values[0] == 2);
	/* Race: another CPU inserted after our initial lookup. */
	parent++;
	injected_error = -EEXIST;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	assert(entries == 2 && values[1] == 2);
	assert(test_stats.learned == 1 && test_stats.existing == 2);
	/* A capacity overflow cannot evict an existing edge or validate silently. */
	parent++;
	injected_error = 0;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	injected_error = -ENOMEM;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	assert(test_stats.update_errors == 2 && entries == 2);
	stack_size = -EFAULT;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	assert(test_stats.stack_errors == 1 && test_stats.deny_decisions == 0);
	assert(test_stats.calls == test_stats.learned + test_stats.existing +
	       test_stats.update_errors + test_stats.stack_errors);
#elif defined(DYNAMIC_OBSERVE_BUILD)
	keys[0] = (struct dynamic_edge){parent, ctx.caller, ctx.callee};
	values[0] = 7;
	entries = 1;
	/* A wrong configured mode must not turn this diagnostic object into enforcement. */
	test_config.mode = DYNAMIC_ENFORCE;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	ctx.callee++;
	test_phase = 1;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	test_phase = 2;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	assert(miss_values[0].count == 2);
	assert(miss_values[0].phase_counts[1] == 1 && miss_values[0].phase_counts[2] == 1);
	assert(miss_values[0].first_pid_tgid == test_pid());
	/* Exercise the insert race, and explicitly account for the simulated competing callback. */
	ctx.callee++;
	injected_error = -EEXIST;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	assert(miss_values[1].count == 2);
	injected_error = -ENOMEM;
	ctx.callee++;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	assert(test_stats.update_errors == 1);
	stack_size = -EFAULT;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	assert(test_stats.stack_errors == 1 && test_stats.misses == 4 && test_stats.hits == 1);
	assert(entries == 1 && values[0] == 7);
	assert(test_stats.calls == 6 && test_phases[1].misses == 1 && test_phases[2].misses == 3);
#else
	/* The fixed monitor must check edges without updating or blocking. */
	keys[0] = (struct dynamic_edge){parent, ctx.caller, ctx.callee};
	values[0] = 7;
	entries = 1;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	ctx.callee++;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	ctx.callee--;
	parent++;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	stack_size = 8;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	assert(entries == 1 && values[0] == 7);
	assert(edge_lookups == 4 && stack_captures == 6 && updates == 0);
	stack_size = 16;
	parent = keys[0].parent;
	ctx.caller = 0;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	assert(edge_lookups == 4 && stack_captures == 7 && updates == 0);
#endif
#ifdef DYNAMIC_ACCOUNTING_BUILD
	missing_config = 1;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
	missing_config = 0;
	missing_stats = 1;
	assert(dynamic_check(&ctx) == EKCFI_RET_ALLOW);
#endif
	assert(message_count == 0);
	return 0;
}
