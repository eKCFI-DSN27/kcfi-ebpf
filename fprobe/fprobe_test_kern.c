/* Copyright (c) 2015 PLUMgrid, http://plumgrid.com
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of version 2 of the GNU General Public
 * License as published by the Free Software Foundation.
 */
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/signal.h>
#include <linux/version.h>
#include <bpf/bpf_helpers.h>

/*
 * Indirect jumps?
 *
 */

int ready = 0;

struct callinfo {
	__u64 callee;
	__u64 caller;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct callinfo);
	__type(value, __u32);
	__uint(max_entries, 500000);
} cfg SEC(".maps");

/*
 * ret_addr - 0x2 should always be 0xff for an indirect call
 * ret_addr - 0x1 should always be 0xd0 to 0xd7
 * In this way we filter out direct call
 *
 * And yes, there might be direct calls with encoding like
 *   e8 xx xx ff dx
 * it is true that we may not filter out direct calls completely
 * but we can achieve complete coverage on the indirect calls
 * i.e. we always over-approximate
 */
static __always_inline int is_indirect(__u64 ret_addr)
{
	unsigned char buf[2];
	bpf_probe_read_kernel(buf, sizeof(buf), (void *)(ret_addr - 0x2));
	return (buf[0] == 0xff && buf[1] >= 0xd0 && buf[1] <= 0xd7) ? 1 : 0;
}

SEC("kprobe.multi/")
int trace_prog(struct pt_regs *ctx)
{
	/*struct callinfo info = { 0 };
	__u32 val = 0;

	bpf_get_stack(ctx, &info, sizeof(info), 0);

	// Needs to filter out direct calls to prevent cfg being
	// flooded by direct call entries
	if (!is_indirect(info.caller))
		return 0;

	bpf_map_update_elem(&cfg, &info, &val, BPF_NOEXIST);
*/
	return 0;
}

SEC("kprobe.multi/")
int policy_prog(struct pt_regs *ctx)
{
	struct callinfo info = { 0 };
	__u32 *val = NULL;

	bpf_get_stack(ctx, &info, sizeof(info), 0);

	// Needs to filter out direct calls to prevent cfg being
	// flooded by direct call entries
	if (!is_indirect(info.caller))
		return 0;

	val = bpf_map_lookup_elem(&cfg, &info);

	/* Keep the lookup cost without emitting or blocking on a miss. */
	(void)val;

	return 0;
}

char _license[] SEC("license") = "GPL";
__u32 _version SEC("version") = LINUX_VERSION_CODE;
