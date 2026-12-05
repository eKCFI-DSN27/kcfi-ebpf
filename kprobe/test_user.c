#include <stdio.h>
#include <unistd.h>

#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <linux/unistd.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#define KPROBE_ADDR(x)	x,
static const uint64_t kprobe_addrs[] = {
#include "kprobe_addrs.inc"
};
#undef KPROBE_ADDR

const char *path = "/sys/fs/bpf/ekcfi";
const char *trace_link_path = "/sys/fs/bpf/ekcfi/trace_link_%llx";
const char *check_link_path = "/sys/fs/bpf/ekcfi/check_link_%llx";
const char *policy_prog_path = "/sys/fs/bpf/ekcfi/kcfi_check";

const char trace_str[] = "trace";
const char check_str[] = "check";

//static const uint64_t kprobe_addrs[] = {0xffffffff810e24b2};

#define ARRAY_SIZE(arr)	(sizeof(arr) / sizeof(*arr))

static int parse_uint_from_file(const char *file, const char *fmt)
{
	FILE *f;
	int ret, err;

	f = fopen(file, "re");

	if (!f)
		return -1;

	err = fscanf(f, fmt, &ret);
	fclose(f);

	return err != 1 ? : ret;
}

static int perf_event_open_probe(uint64_t addr)
{
	struct perf_event_attr attr = { 0 };
	int type = parse_uint_from_file("/sys/bus/event_source/devices/kprobe/type", "%d\n");

	attr.size = sizeof(attr);
	attr.type = type;
	attr.kprobe_addr = addr;
	return syscall(__NR_perf_event_open, &attr, -1, 0, -1, PERF_FLAG_FD_CLOEXEC);
}

static int link_create(int prog_fd, int pfd) {
	union bpf_attr attr = { 0 };

	attr.link_create.prog_fd = prog_fd;
	attr.link_create.target_fd = pfd;
	attr.link_create.attach_type = BPF_PERF_EVENT;

	return syscall(__NR_bpf, BPF_LINK_CREATE, &attr, sizeof(attr));
}

static int kprobe_attach(int prog_fd, uint64_t addr)
{
	int pfd = perf_event_open_probe(addr);
	int link_fd = link_create(prog_fd, pfd);
	close(pfd);
	return link_fd;
}

static int trace(int argc, char *argv[])
{
	char filename[256];
	struct bpf_object *obj;
	struct bpf_program *prog;
	int prog_fd, pfd, link_fd;

	snprintf(filename, sizeof(filename), "%s_kern.o", argv[0]);

	obj = bpf_object__open_file(filename, NULL);
	if (libbpf_get_error(obj)) {
		fprintf(stderr, "opening BPF object file failed\n");
		return 1;
	}

	if (bpf_object__load(obj)) {
		fprintf(stderr, "loading BPF object file failed\n");
		return 1;
	}

	prog = bpf_object__find_program_by_name(obj, "kcfi_trace");
	if (!prog) {
		fprintf(stderr, "prog %s not found\n", "kcfi_trace");
		return 1;
	}

	bpf_object__pin_programs(obj, path);

	prog_fd = bpf_program__fd(prog);
	if (libbpf_get_error(obj)) {
		fprintf(stderr, "Retrieving program fd failed\n");
		return 1;
	}

	for (int i = 0; i < ARRAY_SIZE(kprobe_addrs); i++) {
		fprintf(stderr, "%d/%lu\r", i + 1, ARRAY_SIZE(kprobe_addrs));
		link_fd = kprobe_attach(prog_fd, kprobe_addrs[i]);
		if (link_fd >= 0) {
			snprintf(filename, sizeof(filename), trace_link_path, kprobe_addrs[i]);
			bpf_obj_pin(link_fd, filename);
			close(link_fd);
		}
	}
	fprintf(stderr, "\n");

	return 0;
}

static int check(void)
{
	int fd, link_fd;
	char filename[256];

	fd = bpf_obj_get(policy_prog_path);

	for (int i = 0; i < ARRAY_SIZE(kprobe_addrs); i++) {
		fprintf(stderr, "%d/%lu\r", i + 1, ARRAY_SIZE(kprobe_addrs));

		// detach trace program
		snprintf(filename, sizeof(filename), trace_link_path, kprobe_addrs[i]);
		unlink(filename);

		// attach check program
		link_fd = kprobe_attach(fd, kprobe_addrs[i]);
		if (link_fd >= 0) {
			snprintf(filename, sizeof(filename), check_link_path, kprobe_addrs[i]);
			bpf_obj_pin(link_fd, filename);
			close(link_fd);
		}
	}
	fprintf(stderr, "\n");

	return 0;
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
