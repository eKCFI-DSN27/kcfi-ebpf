#define _DEFAULT_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <bpf.h>
#include <libbpf.h>

#include <ekcfi.h>

#include "fn_type.inc"

#define ARRAY_LEN(arr) (sizeof(arr) / sizeof(arr[0]))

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
	struct bpf_map *call_map;
	int ret = 0, map_fd, prog_fd, inner_map_fd;
	/* Target sets are ragged (see fn_type.inc); the template inner map is
	 * sized to the largest of them, each real one to its own call site. */
	int nr_callees = NR_CALLEES_MAX;
	LIBBPF_OPTS(bpf_map_create_opts, attr);

	attr.map_flags = BPF_F_RDONLY_MAPPING;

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

	inner_map_fd = bpf_map_create(BPF_MAP_TYPE_HASH, NULL, sizeof(__u32),
				      sizeof(__u8), nr_callees, &attr);
	if (inner_map_fd < 0) {
		fprintf(stderr, "Failed to create hashmap '%s'!\n", strerror(errno));
		ret = 1;
		goto obj_close;
	}

	call_map = bpf_object__find_map_by_name(obj, "call_map");
	if (!call_map) {
		fprintf(stderr, "Failed to load hash of maps from test prog\n");
		close(inner_map_fd);
		ret = 1;
		goto obj_close;
	}

	if (bpf_map__set_inner_map_fd(call_map, inner_map_fd)) {
		fprintf(stderr, "Failed to set inner_map_fd for hash of maps\n");
		close(inner_map_fd);
		ret = 1;
		goto obj_close;
	}

	if (bpf_object__load(obj)) {
		fprintf(stderr, "ERROR: loading BPF object file failed\n");
		close(inner_map_fd);
		ret = 1;
		goto obj_close;
	}

	close(inner_map_fd);

	map_fd = bpf_object__find_map_fd_by_name(obj, "call_map");
	if (map_fd < 0) {
		fprintf(stderr, "ERROR: finding call_map in object file failed\n");
		ret = 1;
		goto obj_close;
	}

	int nr_sites = 0, nr_edges = 0;

	for (int i = 0; i < ARRAY_LEN(call_trace); i++) {
		__u32 caller_key = (__u32)(call_trace[i].caller & 0xFFFFFFFF);
		if (!caller_key)
			continue;

		/* Create inner map for this caller, sized to its target set */
		inner_map_fd = bpf_map_create(BPF_MAP_TYPE_HASH, NULL, sizeof(__u32),
					      sizeof(__u8), call_trace[i].n, &attr);
		if (inner_map_fd < 0) {
			fprintf(stderr, "Failed to create hashmap '%s'!\n", strerror(errno));
			ret = 1;
			goto obj_close;
		}

		/* Add inner map to call_map */
		if (bpf_map_update_elem(map_fd, &caller_key, &inner_map_fd, BPF_ANY)) {
			fprintf(stderr, "Update outer map failed\n");
			close(inner_map_fd);
			ret = 1;
			goto obj_close;
		}
		nr_sites++;

		/* Add all callees */
		for (int j = 0; j < call_trace[i].n; j++) {
			__u8 val = 0;
			__u32 callee_key = (__u32)(callee_pool[call_trace[i].off + j] & 0xFFFFFFFF);

			/* Skip empty entries */
			if (!callee_key)
				continue;

			if (bpf_map_update_elem(inner_map_fd, &callee_key, &val, BPF_ANY)) {
				fprintf(stderr, "Update inner map failed\n");
				close(inner_map_fd);
				ret = 1;
				goto obj_close;
			}
			nr_edges++;
		}
		close(inner_map_fd);
	}

	printf("Loaded %d call sites, %d callees\n", nr_sites, nr_edges);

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
	}

obj_close:
	bpf_object__close(obj);
	return ret;
}
