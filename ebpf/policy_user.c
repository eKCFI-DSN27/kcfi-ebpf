#define _DEFAULT_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <bpf.h>
#include <libbpf.h>

#include <ekcfi.h>

#include "traces.inc"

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
	struct bpf_map *edge_map;
	int ret = 0, map_fd, prog_fd;
	int nr_callees = ARRAY_LEN(call_trace[0].callees);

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

	/* Size the flat edge map to the number of edges */
	long nr_edges = 0;
	for (int i = 0; i < ARRAY_LEN(call_trace); i++) {
		if (!(__u32)call_trace[i].caller)
			continue;
		for (int j = 0; j < nr_callees; j++)
			if ((__u32)call_trace[i].callees[j])
				nr_edges++;
	}

	edge_map = bpf_object__find_map_by_name(obj, "edge_map");
	if (!edge_map || bpf_map__set_max_entries(edge_map, nr_edges)) {
		fprintf(stderr, "Failed to size edge_map\n");
		ret = 1;
		goto obj_close;
	}

	/* load BPF program */
	if (bpf_object__load(obj)) {
		fprintf(stderr, "ERROR: loading BPF object file failed\n");
		ret = 1;
		goto obj_close;
	}

	map_fd = bpf_map__fd(edge_map);

	for (int i = 0; i < ARRAY_LEN(call_trace); i++) {
		__u64 caller_key = (__u32)(call_trace[i].caller & 0xFFFFFFFF);
		if (!caller_key)
			continue;

		for (int j = 0; j < nr_callees; j++) {
			__u8 val = 0;
			__u64 callee_key = (__u32)(call_trace[i].callees[j] & 0xFFFFFFFF);
			__u64 key = (caller_key << 32) | callee_key;

			/* Skip empty entires */
			if (!callee_key)
				continue;

			if (bpf_map_update_elem(map_fd, &key, &val, BPF_ANY)) {
				fprintf(stderr, "Update edge map failed '%s'\n", strerror(errno));
				ret = 1;
				goto obj_close;
			}
		}
	}
	printf("edge_map: %ld edges\n", nr_edges);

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
	syscall(451); // FIXME what is this for?

obj_close:
	bpf_object__close(obj);
	return ret;
}
