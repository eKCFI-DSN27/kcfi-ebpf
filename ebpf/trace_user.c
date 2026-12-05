#define _DEFAULT_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <bpf.h>
#include <libbpf.h>

#include <ekcfi.h>

// #include "traces.inc"

#define ARRAY_LEN(arr) sizeof(arr) / sizeof(arr[0])

static int ekcfi_attach(int prog_fd)
{
	int ret = 0, proc_fd;
	union ekcfi_attr attr = { .prog_fd = prog_fd };

	proc_fd = open("/proc/ekcfi", O_RDWR|O_CLOEXEC);
	if (proc_fd < 0) {
		perror("open");
		return -1;
	}

	if (ioctl(proc_fd, EKCFI_ATTACH_BPF, &attr) < 0) {
		perror("ioctl");
		ret = -1;
	}

	close(proc_fd);
	return ret;
}

int main(int argc, char *argv[])
{
	char filename[256];
	struct bpf_object *obj;
	struct bpf_program *prog;
	int ret = 0, prog_fd;

	const char *suffix = "_user";
	size_t argv0_len = strlen(argv[0]);
	size_t suffix_len = strlen(suffix);
	if (argv0_len >= suffix_len && strcmp(argv[0] + argv0_len - suffix_len, suffix) == 0) {
		snprintf(filename, sizeof(filename), "%.*s_kern.o",
			 (int)(argv0_len - suffix_len), argv[0]);
	} else {
		fprintf(stderr, "ERROR: filename does not end with _user\n");
		return 1;
	}

	obj = bpf_object__open_file(filename, NULL);
	if (libbpf_get_error(obj)) {
		fprintf(stderr, "ERROR: opening BPF object file failed\n");
		return 1;
	}

	/* load BPF program */
	if (bpf_object__load(obj)) {
		fprintf(stderr, "ERROR: loading BPF object file failed\n");
		ret = 1;
		goto obj_close;
	}

	prog = bpf_object__find_program_by_name(obj, "ebpf_ekcfi_check");
	if (!prog) {
		fprintf(stderr, "ERROR: finding ebpf_ekcfi_check in object file failed\n");
		ret = 1;
		goto obj_close;
	}

	prog_fd = bpf_program__fd(prog);

	if (ekcfi_attach(prog_fd) < 0) {
		fprintf(stderr, "ERROR: ekcfi_attach failed\n");
		ret = 1;
		goto obj_close;
	}

	// At this point our module is holding the prog refcnt


	if (bpf_object__pin_maps(obj, "/sys/fs/bpf/")) { // FIXME What is this for?
		fprintf(stderr, "ERROR: pinning maps to /sys/fs/bpf/ failed\n");
		ret = 1;
	}
obj_close:
	bpf_object__close(obj);
	return ret;
}
