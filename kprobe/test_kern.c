#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>

#define INT3_INSN_SIZE		1

static __always_inline
unsigned long read_target_reg(struct pt_regs *ctx, __u8 *buf)
{
#define __CASE(byte, reg)	case byte: return ctx->reg

	/* The inst has REX prefix */
	if (buf[0] == 0xff) {
		switch (buf[1] & 0x0f) {
		__CASE(0x0, r8);
		__CASE(0x1, r9);
		__CASE(0x2, r10);
		__CASE(0x3, r11);
		__CASE(0x4, r12);
		__CASE(0x5, r13);
		__CASE(0x6, r14);
		__CASE(0x7, r15);
		default:
			return 0;
		}
	} else {
		switch (buf[0] & 0x0f) {
		__CASE(0x0, rax);
		__CASE(0x1, rcx);
		__CASE(0x2, rdx);
		__CASE(0x3, rbx);
		__CASE(0x4, rsp); /* should not hit */
		__CASE(0x5, rbp);
		__CASE(0x6, rsi);
		__CASE(0x7, rdi);
		default:
			return 0;
		}
	}

#undef __CASE
}

static __always_inline
unsigned long get_target_addr(struct pt_regs *ctx)
{
	__u8 buf[2] = { 0 };

	/*
	 * There can be 4 encodings for the indirect control flow transfer:
	 *
	 * ff dx    # indirect call
	 * ff ex    # indirect jmp
	 * 41 ff dx # indirect call with REX prefix
	 * 41 ff ex # indirect jmp with REX prefix
	 *
	 * An important thing to note is that our ctx->rip points to the 2nd
	 * byte of this call instruction, which is the case for kprobe (since
	 * the interrupt fires after hiting the 1st int3 byte)
	 */
	bpf_probe_read_kernel(buf, sizeof(buf), (const void *)ctx->rip);

	return read_target_reg(ctx, buf);
}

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

SEC("kprobe/")
int kcfi_trace(struct pt_regs *ctx)
{
	struct callinfo info = { 0 };
	__u8 val = 0;
	__u64 source = ctx->rip - INT3_INSN_SIZE;
	__u64 target = get_target_addr(ctx);

	info.callee = target;
	info.caller = source;

	bpf_map_update_elem(&cfg, &info, &val, BPF_NOEXIST);

	return 0;
}

SEC("kprobe/")
int kcfi_check(struct pt_regs *ctx)
{
	__u64 stack[2] = { 0 };
	struct callinfo info = { 0 };
	__u64 source = ctx->rip - INT3_INSN_SIZE;
	__u64 target = get_target_addr(ctx);

	info.callee = target;
	info.caller = source;

	bpf_get_stack(ctx, &stack, sizeof(stack), BPF_F_SKIP_FIELD_MASK & 3);
	bpf_get_stack(ctx, &stack, sizeof(stack), BPF_F_SKIP_FIELD_MASK & 3);
	bpf_map_lookup_elem(&cfg, &info);

	return 0;
}

char _license[] SEC("license") = "GPL";
