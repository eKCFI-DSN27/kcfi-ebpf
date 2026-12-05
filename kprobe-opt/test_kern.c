#include <linux/ptrace.h>
#include <bpf_helpers.h>

#define ARR_SZ(a)	sizeof(a) / sizeof(*a)

#ifdef NOP_OPT
//SEC("kprobe/__x64_sys_kcfi_bench+0x42")
SEC("kprobe/kcfi_bench_test_func+0x3d")
#else
SEC("kprobe/kcfi_bench_test_func+0x33")
#endif
int bpf_prog1(struct pt_regs *ctx)
{
	/*
	unsigned long stack[8];
	int i;

	bpf_get_stack(ctx, stack, sizeof(stack), 0);

	for (int i = 0; i < ARR_SZ(stack); i++)
		bpf_printk("stack[%d] = 0x%lx\n", i, stack[i]);
	*/

	// bpf_get_current_pid_tgid();

	return 0;
}

char _license[] SEC("license") = "GPL";
