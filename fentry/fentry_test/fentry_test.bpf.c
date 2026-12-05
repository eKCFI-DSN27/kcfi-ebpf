// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2019 Facebook
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include "fentry_test.h"

/*
 * Potential problems
 *   - Reliability of stack trace
 *   - No way to stop execution
 *   - Certain functions cannot be ftraced
 */

#define TASK_COMM_LEN 16
const char task_name[] = "cat";

struct callinfo {
	__u64 callee; // Callee symbol + 0x5
	__u64 caller; // The instr after call in caller
	__u64 parent; // The instr after call in caller's parent
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct callinfo);
	__type(value, __u32);
	__uint(max_entries, 8192);
} call_map SEC(".maps");

int ready = 0;

static __always_inline int _trace(unsigned long long *ctx)
{
	struct callinfo info = { 0 };
	char task_comm[16] = { 0 };
	__u32 valid = 1;

	// We only want to check for a specific program
	bpf_get_current_comm(task_comm, sizeof(task_comm));
	if (bpf_strncmp(task_comm, sizeof(task_comm), task_name))
		return 0;

	// Grab the frames, skipping first 3 bpf frames:
	//   callee would be in stack[0]
	//   caller would be ni stack[1]
	bpf_get_stack(ctx, &info, sizeof(info), BPF_F_SKIP_FIELD_MASK & 3);

	// Insert the call information into call_map
	bpf_map_update_elem(&call_map, &info, &valid, BPF_ANY);

	bpf_printk("0x%llx 0x%llx 0x%llx\n", info.parent, info.caller, info.callee);

	return 0;
}

static __always_inline int _policy(unsigned long long *ctx)
{
	struct callinfo info = { 0 };
	char task_comm[16] = { 0 };
	__u32 *valid;
	__u64 stack[8] = { 0 };
	int i = 0;

	if (!ready)
		return 0;

	// We only want to check for a specific program
	bpf_get_current_comm(task_comm, sizeof(task_comm));
	if (bpf_strncmp(task_comm, sizeof(task_comm), task_name))
		return 0;

	// Grab the frames, skipping first 3 bpf frames:
	//   callee would be in stack[0]
	//   caller would be ni stack[1]
	bpf_get_stack(ctx, &info, sizeof(info), BPF_F_SKIP_FIELD_MASK & 3);

	// Query the call information from call_map
	valid = bpf_map_lookup_elem(&call_map, &info);

	bpf_get_stack(ctx, stack, sizeof(stack), 0);

	/* Misses are nonblocking and silent; preserve the lookup above. */
	(void)valid;

	return 0;
}

#define DEFINE_FENTRY(FUNC)	\
SEC("fentry/" #FUNC)	\
int FUNC##_trace(unsigned long long *ctx) {	\
	return _trace(ctx);	\
}	\
SEC("fentry/" #FUNC)	\
int FUNC##_policy(unsigned long long *ctx) {	\
	return _policy(ctx);	\
}

DEFINE_FENTRY(__x64_sys_read)
DEFINE_FENTRY(ksys_read)
DEFINE_FENTRY(__fdget_pos)
DEFINE_FENTRY(vfs_read)
DEFINE_FENTRY(read_null)
DEFINE_FENTRY(mpls_exit)

char LICENSE[] SEC("license") = "GPL";
