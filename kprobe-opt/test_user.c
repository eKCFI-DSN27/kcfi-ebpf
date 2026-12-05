#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#include <libbpf.h>

#define nr_rounds 8192

int main(int argc, char *argv[])
{
	struct bpf_link *link = NULL;
	struct bpf_program *prog;
	struct bpf_object *obj;
	char filename[256];
	static unsigned long data[nr_rounds] = { 0 };
	FILE *output;

	snprintf(filename, sizeof(filename), "%s_kern.o", argv[0]);

	obj = bpf_object__open_file(filename, NULL);
	if (libbpf_get_error(obj)) {
		fprintf(stderr, "ERROR: opening BPF object file failed\n");
		return 1;
	}

	prog = bpf_object__find_program_by_name(obj, "bpf_prog1");
	if (!prog) {
		fprintf(stderr, "finding a prog in obj file failed\n");
		goto cleanup;
	}

	/* load BPF program */
	if (bpf_object__load(obj)) {
		fprintf(stderr, "ERROR: loading BPF object file failed\n");
		goto cleanup;
	}

	link = bpf_program__attach(prog);
	if (libbpf_get_error(link)) {
		fprintf(stderr, "ERROR: bpf_program__attach failed\n");
		link = NULL;
		goto cleanup;
	}

	sleep(5);

	for (int i = 0; i < nr_rounds; i++)
		data[i] = syscall(451, 2);

	output = fopen("data.txt", "w");
	if (!output)
		goto cleanup;

	for (int i = 0; i < nr_rounds; i++)
		fprintf(output, "%ld\n", data[i]);

	fclose(output);

cleanup:
	bpf_link__destroy(link);
	bpf_object__close(obj);
	return 0;
}
