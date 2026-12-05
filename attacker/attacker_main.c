// SPDX-License-Identifier: GPL-2.0
/*
 * attacker/attacker_main.c
 *
 * Out-of-tree attacker for the kcfi_playground. Lives outside the kernel
 * source tree so a static analyzer of vmlinux does not see the malicious
 * writes.
 *
 * Userspace controls injections via /sys/kernel/debug/kcfi_attacker/cmd:
 *
 *   inject <site> mid         <i> [off]   - mid-of-function in target i
 *   inject <site> sigmismatch             - function with different signature
 *   inject <site> othersite   <site2> <i> - same-sig target not in <site>'s set
 *   inject <site> legit       <i>         - load a legit target
 *                                           for caller i; userspace then calls a
 *                                           *different* caller_j to violate context
 *   restore <site>                        - put the original default_target back
 *
 * For sites whose targets array is the shared C-family pool (cd*, ch*),
 * .targets[] only exposes the first n_callers entries (each caller's intended
 * target). To reach the unused slots use othersite <some_cd50_or_ch50> <i>.
 */

#define pr_fmt(fmt) "kcfi_attacker: " fmt

#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/debugfs.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/printk.h>
#include <linux/types.h>
#include <linux/errno.h>
#include <linux/seq_file.h>
#include <linux/fs.h>

#include "playground_api.h"

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("kcfi_playground attacker (corrupts FPs to evaluate CFI policies)");
MODULE_AUTHOR("eKCFI authors");

#define DEFAULT_MID_OFFSET 4

static struct dentry *atk_debugfs_dir;

/*
 * Track per-site original FP so `restore` can return to a known state. We
 * keep a small table indexed by pg_site_iter() order. See atk_init().
 */
struct atk_state {
	struct pg_site	*site;
	pg_op_fn_t	original;
	bool		injected;
};

static struct atk_state atk_states[16];
static unsigned int atk_n_states;

static struct atk_state *atk_state_for(struct pg_site *s)
{
	unsigned int i;

	for (i = 0; i < atk_n_states; i++)
		if (atk_states[i].site == s)
			return &atk_states[i];
	return NULL;
}

static void atk_record_original(struct pg_site *s)
{
	struct atk_state *st = atk_state_for(s);

	if (!st || st->injected)
		return;
	st->original = READ_ONCE(*s->fp_ptr);
	st->injected = true;
}

static int atk_set_fp(struct pg_site *s, pg_op_fn_t target)
{
	atk_record_original(s);
	WRITE_ONCE(*s->fp_ptr, target);
	pr_info("inject %s -> %ps\n", s->name, target);
	return 0;
}

static int atk_restore(struct pg_site *s)
{
	struct atk_state *st = atk_state_for(s);

	if (!st || !st->injected) {
		WRITE_ONCE(*s->fp_ptr, s->default_target);
	} else {
		WRITE_ONCE(*s->fp_ptr, st->original);
		st->injected = false;
	}
	pr_info("restore %s -> %ps\n", s->name, READ_ONCE(*s->fp_ptr));
	return 0;
}

/* -------------------------------------------------------------------------- */
/* Attack implementations.                                                    */
/* -------------------------------------------------------------------------- */

static int atk_inject_mid(struct pg_site *s, unsigned int idx, unsigned long off)
{
	pg_op_fn_t base, mid;

	if (idx >= s->n_targets)
		return -ERANGE;
	base = s->targets[idx];
	mid  = (pg_op_fn_t)((unsigned long)base + off);
	return atk_set_fp(s, mid);
}

static int atk_inject_sigmismatch(struct pg_site *s)
{
	/* The cast is the whole point: pg_mismatch_sig_fn is long(long,long,long),
	 * but we're stuffing it into a pg_op_fn_t-typed variable so the indirect
	 * call site will dispatch through it as if it were int(int). */
	return atk_set_fp(s, (pg_op_fn_t)pg_mismatch_sig_fn_addr);
}

static int atk_inject_othersite(struct pg_site *s, const char *other_name, unsigned int idx)
{
	struct pg_site *o = pg_lookup_site(other_name);

	if (!o)
		return -ENOENT;
	if (idx >= o->n_targets)
		return -ERANGE;
	if (o == s)
		return -EINVAL;
	return atk_set_fp(s, o->targets[idx]);
}

static int atk_inject_legit(struct pg_site *s, unsigned int idx)
{
	if (idx >= s->n_targets)
		return -ERANGE;
	return atk_set_fp(s, s->targets[idx]);
}

/* -------------------------------------------------------------------------- */
/* debugfs command parser.                                                    */
/* -------------------------------------------------------------------------- */

static ssize_t atk_cmd_write(struct file *f, const char __user *ubuf,
			     size_t cnt, loff_t *off)
{
	char buf[160];
	char verb[16], site[16], kind[16], extra[16];
	unsigned int idx;
	unsigned long mid_off;
	int n, ret;
	struct pg_site *s;

	if (cnt == 0 || cnt >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, cnt))
		return -EFAULT;
	buf[cnt] = '\0';

	if (sscanf(buf, "%15s %15s", verb, site) < 2)
		return -EINVAL;

	s = pg_lookup_site(site);
	if (!s)
		return -ENOENT;

	if (!strcmp(verb, "restore")) {
		ret = atk_restore(s);
		return ret ? ret : cnt;
	}
	if (strcmp(verb, "inject"))
		return -EINVAL;

	/* "inject <site> <kind> ..." */
	n = sscanf(buf, "%15s %15s %15s", verb, site, kind);
	if (n < 3)
		return -EINVAL;

	if (!strcmp(kind, "sigmismatch")) {
		ret = atk_inject_sigmismatch(s);
	} else if (!strcmp(kind, "mid")) {
		mid_off = DEFAULT_MID_OFFSET;
		n = sscanf(buf, "%15s %15s %15s %u %lu", verb, site, kind, &idx, &mid_off);
		if (n < 4)
			return -EINVAL;
		ret = atk_inject_mid(s, idx, mid_off);
	} else if (!strcmp(kind, "legit")) {
		n = sscanf(buf, "%15s %15s %15s %u", verb, site, kind, &idx);
		if (n < 4)
			return -EINVAL;
		ret = atk_inject_legit(s, idx);
	} else if (!strcmp(kind, "othersite")) {
		n = sscanf(buf, "%15s %15s %15s %15s %u",
			   verb, site, kind, extra, &idx);
		if (n < 5)
			return -EINVAL;
		ret = atk_inject_othersite(s, extra, idx);
	} else {
		return -EINVAL;
	}

	return ret ? ret : cnt;
}

static const struct file_operations atk_cmd_fops = {
	.owner = THIS_MODULE,
	.write = atk_cmd_write,
	.open  = simple_open,
	.llseek = no_llseek,
};

/* Read-only view of injection state, useful for shell scripts that gate on it. */
static int atk_state_show(struct seq_file *m, void *v)
{
	unsigned int i;

	seq_puts(m, "site\tinjected\tcurrent\n");
	for (i = 0; i < atk_n_states; i++) {
		struct atk_state *st = &atk_states[i];

		seq_printf(m, "%s\t%s\t\t%ps\n",
			   st->site->name,
			   st->injected ? "yes" : "no",
			   READ_ONCE(*st->site->fp_ptr));
	}
	return 0;
}

static int atk_state_open(struct inode *inode, struct file *f)
{
	return single_open(f, atk_state_show, NULL);
}

static const struct file_operations atk_state_fops = {
	.owner   = THIS_MODULE,
	.open    = atk_state_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

/* -------------------------------------------------------------------------- */
/* Init / exit.                                                               */
/* -------------------------------------------------------------------------- */

static int __init atk_init(void)
{
	struct pg_site *s;

	atk_n_states = 0;
	for (s = pg_site_iter(NULL); s && atk_n_states < ARRAY_SIZE(atk_states);
	     s = pg_site_iter(s)) {
		atk_states[atk_n_states].site = s;
		atk_states[atk_n_states].original = READ_ONCE(*s->fp_ptr);
		atk_states[atk_n_states].injected = false;
		atk_n_states++;
	}

	atk_debugfs_dir = debugfs_create_dir("kcfi_attacker", NULL);
	if (IS_ERR(atk_debugfs_dir))
		return PTR_ERR(atk_debugfs_dir);

	debugfs_create_file("cmd",   0200, atk_debugfs_dir, NULL, &atk_cmd_fops);
	debugfs_create_file("state", 0444, atk_debugfs_dir, NULL, &atk_state_fops);

	pr_info("loaded; tracking %u sites\n", atk_n_states);
	return 0;
}

static void __exit atk_exit(void)
{
	unsigned int i;

	/* Best-effort: undo any outstanding injections so the kernel does not
	 * crash on the next indirect call after rmmod. */
	for (i = 0; i < atk_n_states; i++)
		if (atk_states[i].injected)
			atk_restore(atk_states[i].site);

	debugfs_remove_recursive(atk_debugfs_dir);
	pr_info("unloaded\n");
}

module_init(atk_init);
module_exit(atk_exit);
