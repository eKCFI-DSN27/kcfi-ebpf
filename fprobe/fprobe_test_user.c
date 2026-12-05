// SPDX-License-Identifier: GPL-2.0
#include <stdio.h>
#include <unistd.h>
#include <linux/unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>

static char *fprobe_syms[] = {
#define FPROBE_SYM(x)	#x,
#include "fprobe.inc"
#undef FPROBE_SYM
};

const char *path = "/sys/fs/bpf/ekcfi";
const char *trace_link_path = "/sys/fs/bpf/ekcfi/trace_link";
const char *check_link_path = "/sys/fs/bpf/ekcfi/check_link";
const char *policy_prog_path = "/sys/fs/bpf/ekcfi/policy_prog";

const char trace_str[] = "trace";
const char check_str[] = "check";

static int fprobe_attach(int fd)
{
	union bpf_attr attr = { 0 };

	/*
	 * attach_kprobe_multi tries to find all matches from kallsyms
	 * this will contain functions that cannot be attached
	 * So we do the attachment ourselves
	 */
	attr.link_create.prog_fd = fd;
	attr.link_create.target_fd = 0;
	attr.link_create.attach_type = BPF_TRACE_KPROBE_MULTI;
	attr.link_create.flags = 0;
	attr.link_create.kprobe_multi.flags = 0;
	attr.link_create.kprobe_multi.cnt = sizeof(fprobe_syms) / sizeof(*fprobe_syms);
	attr.link_create.kprobe_multi.syms = (__u64)fprobe_syms;
	attr.link_create.kprobe_multi.addrs = 0;
	attr.link_create.kprobe_multi.cookies = 0;

	return syscall(__NR_bpf, BPF_LINK_CREATE, &attr, sizeof(attr));
}

static int trace(int argc, char *argv[])
{
	struct bpf_program *prog;
	struct bpf_object *obj;
	int fd, link_fd;
	char filename[256];

	snprintf(filename, sizeof(filename), "%s_kern.o", argv[0]);
	obj = bpf_object__open_file(filename, NULL);
	if (libbpf_get_error(obj)) {
		fprintf(stderr, "ERROR: opening BPF object file failed\n");
		return 0;
	}

	prog = bpf_object__find_program_by_name(obj, "trace_prog");
	if (!prog) {
		printf("finding a prog in obj file failed\n");
		goto cleanup;
	}

	/* load BPF program */
	if (bpf_object__load(obj)) {
		fprintf(stderr, "ERROR: loading BPF object file failed %d\n", errno);
		goto cleanup;
	}
	fd = bpf_program__fd(prog);

	link_fd = fprobe_attach(fd);
	if (link_fd < 0) {
		fprintf(stderr, "ERROR: attach BPF failed %d\n", errno);
		goto cleanup;
	}

	bpf_object__pin_programs(obj, path);
	bpf_obj_pin(link_fd, trace_link_path);

cleanup:
	close(link_fd);
	bpf_object__close(obj);
	return 0;
}

static int check(void)
{
	int fd, link_fd;

	// detach trace program
	unlink(trace_link_path);
	fd = bpf_obj_get(policy_prog_path);
	link_fd = fprobe_attach(fd);

	return bpf_obj_pin(link_fd, check_link_path);
}

int main(int argc, char *argv[])
{
	if (!strncmp(trace_str, argv[1], sizeof(trace_str)))
		return trace(argc, argv);
	else if (!strncmp(check_str, argv[1], sizeof(check_str)))
		return check();
	else
		return 1;
}

