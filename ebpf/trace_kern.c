#include <linux/bpf.h>

#include <bpf_helpers.h>

#include <ekcfi.h>

#define TASK_COMM_LEN 16

const char task_name[] = "uname";

// FIXME there are multiple definitions of callinfo or call_info.
struct callinfo {
	__u64 callee;
	__u64 caller;
	__u64 parent;
};

// FIXME there are multiple definitions of call_map using either callinfo or call_info.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__type(key, struct callinfo);
	__type(value, __u8);
	__uint(max_entries, 300000);
} call_map SEC(".maps");

// FIXME the repo is inconsistent here and there. This is a workaround to
// at least run something. Eventually we will remove these preprocessing directives
// and potentially create different BPF programs for them

// VERSION 1: What the README claims. Print src => dst to trace
#define VERSION 1
// VERSION 2: Call site sensitive. Store trace in map. FIXME this is never run recently
// #define VERSION 2

SEC("tracepoint/ekcfi/ekcfi_check")
int ebpf_ekcfi_check(struct ekcfi_ctx *ctx)
{
#if VERSION == 1
	char task_comm[16];

	bpf_get_current_comm(task_comm, sizeof(task_comm));
	if (bpf_strncmp(task_comm, sizeof(task_comm), task_name))
		return EKCFI_RET_ALLOW;

	bpf_printk("0x%llx => 0x%llx", ctx->caller, ctx->callee);
	return EKCFI_RET_ALLOW;
#else
	char task_comm[16];
	__u64 stack[2] = { 0 };
	struct callinfo info = { 0 };
	int i = 0;
	unsigned char first_byte = 0;
	__u64 addr_after_callsite = 0;
	__u8 val = 0;

	bpf_get_stack(ctx, &stack, sizeof(stack), BPF_F_SKIP_FIELD_MASK & 3);

	// Assuming we have LLVM-KCFI, it will unfold the memory operands
	// of the indirect call inst, i.e. the target will always be in a
	// register, which means the instruction is either 2 or 3 bytes long
	/*bpf_probe_read_kernel(&first_byte, sizeof(first_byte),
			      (void *)ctx->caller);

	switch (first_byte) {
	case 0xff:
		// This is a 2-byte indirect call, e.g. call *%rax
		addr_after_callsite = ctx->caller + 0x2;
		break;
	case 0x41:
		// This is a 3-byte indirect call, e.g. call *%r11
		addr_after_callsite = ctx->caller + 0x3;
		break;
	default:
		bpf_printk("Invalid call instruction, first_byte = 0x%u\n",
			   (unsigned)first_byte);
	}

	// Add 5 to callee symbol addr to accomodate the 5-byte nop offset
	// of fentry
	//bpf_printk("0x%llx => 0x%llx => 0x%llx\n",
	//	   info.parent, addr_after_callsite, ctx->callee + 0x5);
	*/

	info.callee = ctx->callee;
	info.caller = ctx->caller;
	info.parent = stack[1];

	bpf_map_update_elem(&call_map, &info, &val, 0);

	return EKCFI_RET_ALLOW;
#endif
}

char _license[] SEC("license") = "GPL";
