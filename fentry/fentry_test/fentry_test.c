// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
// Copyright (c) 2019 Facebook
#include <argp.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "fentry_test.h"
#include "fentry_test.skel.h"

#define ASSERT_EQ(lhs, rhs, msg) assert(lhs == rhs && msg)
#define ASSERT_OK(val, msg)		\
({					\
	assert(val >= 0 && msg);	\
	1;				\
})

#define ASSERT_OK_PTR(pval, msg)	\
({					\
	__u64 _val_tmp = (__u64)pval;	\
	assert(_val_tmp >= 0 && msg);	\
	1;				\
})

int main(void)
{
	struct fentry_test_bpf *skel;
	int err;

	skel = fentry_test_bpf__open_and_load();
	if (!ASSERT_OK_PTR(skel, "skel_open_and_load"))
		return 1;

	err = fentry_test_bpf__attach(skel);
	if (!ASSERT_OK(err, "skel_attach"))
		goto out;

	// Gather some trace
	system("cat /dev/null");

	skel->bss->ready = 1;

	// Enforce
	system("cat /dev/null");

out:
	fentry_test_bpf__destroy(skel);
	return 0;
}
