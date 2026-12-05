#define _DEFAULT_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <bpf.h>
#include <libbpf.h>

#include <ekcfi.h>

#define ARRAY_LEN(arr) sizeof(arr) / sizeof(arr[0])
#define ADDR_LINE_LEN 18 // 16 hex digits + newline + null terminator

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

// FIXME
// In this program (policy_fentry_user) map entries are read during run time;
// other programs (policy_user) build the map entries into the binary at compile time.
static int load_fn_entries(int map_fd, const char *fn_entries_file)
{
	FILE *f;
	char line[ADDR_LINE_LEN];
	int count = 0;

	f = fopen(fn_entries_file, "r");
	if (!f) {
		fprintf(stderr, "Failed to open %s: %s\n", fn_entries_file, strerror(errno));
		return -1;
	}

	while (fgets(line, sizeof(line), f)) {
		__u64 addr;
		__u32 addr_key;
		__u8 val = 0;
		char *endptr;

		// Remove trailing newline
		line[strcspn(line, "\n")] = 0;

		// Parse hex address
		errno = 0;
		addr = (__u64)strtoull(line, &endptr, 16);
		if (errno != 0 || *endptr != '\0') {
			fprintf(stderr, "Invalid address format: %s\n", line);
			goto bad_exit;
		}

		if (addr < 0xffffffff81000000ULL || addr > 0xffffffff84000000ULL) {
			fprintf(stderr, "Unexpected address range: %s\n", line);
			goto bad_exit;
		}

		addr_key = (__u32)(addr & 0xFFFFFFFF);

		// Add to map
		if (bpf_map_update_elem(map_fd, &addr_key, &val, BPF_ANY)) {
			fprintf(stderr, "Failed to update map: %s\n", strerror(errno));
			goto bad_exit;
		}

		count++;
	}

	fclose(f);
	printf("Loaded %d function entries\n", count);
	return 0;

bad_exit:

	fclose(f);
	return -1;
}

int main(int argc, char *argv[])
{
	char filename[256];
	struct bpf_object *obj;
	struct bpf_program *prog;
	struct bpf_map *fn_map;
	int ret = 0, map_fd, prog_fd;

	if (argc < 2) {
		fprintf(stderr, "Usage: %s <fn_entries_file>\n", argv[0]);
		fprintf(stderr, "Example: %s fn_entries.txt\n", argv[0]);
		return 1;
	}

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

	fn_map = bpf_object__find_map_by_name(obj, "fn_entries_map");
	if (!fn_map) {
		fprintf(stderr, "ERROR: finding fn_entries_map in object file failed\n");
		ret = 1;
		goto obj_close;
	}

	map_fd = bpf_map__fd(fn_map);
	if (map_fd < 0) {
		fprintf(stderr, "ERROR: getting map fd failed\n");
		ret = 1;
		goto obj_close;
	}

	/* Load function entries from file */
	if (load_fn_entries(map_fd, argv[1]) < 0) {
		fprintf(stderr, "ERROR: failed to load function entries\n");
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
	syscall(451); // FIXME what is this for?

obj_close:
	bpf_object__close(obj);
	return ret;
}
