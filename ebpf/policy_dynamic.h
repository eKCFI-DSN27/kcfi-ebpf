#ifndef EKCFI_POLICY_DYNAMIC_H
#define EKCFI_POLICY_DYNAMIC_H

#include <linux/types.h>

#define DYNAMIC_CAPACITY 262144

enum dynamic_mode {
	DYNAMIC_LEARN = 0,
	DYNAMIC_ENFORCE = 1,
	DYNAMIC_OBSERVE = 2,
};

struct dynamic_edge {
	__u64 parent;
	__u64 caller;
	__u64 callee;
};

struct dynamic_config {
	__u32 mode;
	__u32 messages; /* Reserved ABI field; policies are always silent. */
};

struct dynamic_stats {
	__u64 calls;
	__u64 stack_errors;
	__u64 existing;
	__u64 learned;
	__u64 update_errors;
	__u64 hits;
	__u64 misses;
	__u64 deny_decisions; /* Would-deny diagnostics, never actual denials. */
};

struct dynamic_miss {
	__u64 count;
	__u64 phase_counts[4];
	__u64 first_pid_tgid;
	__u64 first_ns;
	char comm[16];
};

/* Compatibility helper: every policy is a nonblocking overhead monitor. */
static inline unsigned dynamic_action(unsigned mode, int found)
{
	(void)mode;
	(void)found;
	return 0U;
}

#endif
