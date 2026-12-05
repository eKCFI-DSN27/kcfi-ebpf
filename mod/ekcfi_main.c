/* SPDX-License-Identifier: GPL-2.0 */

#define pr_fmt(fmt) "ekcfi: " fmt

#include <linux/bpf.h>
#include <linux/bsearch.h>
#include <linux/capability.h>
#include <linux/compiler.h>
#include <linux/filter.h>
#include <linux/memory.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/panic.h>
#include <linux/percpu-defs.h>
#include <linux/perf_event.h>
#include <linux/preempt.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/spinlock.h>
#include <linux/static_call.h>
#include <linux/vmalloc.h>

#include <asm/text-patching.h>

#include "ekcfi.h"

MODULE_AUTHOR("eKCFI authors");
MODULE_LICENSE("GPL");

#define EKCFI_FILE_NAME "ekcfi"

#define EKCFI_PATCH_SIZE 5

struct ekcfi_tbl {
	u64 *ekcfi_data;
	u64 len;
};

static struct ekcfi_tbl __rcu *ekcfi_tbl __read_mostly;
static DEFINE_SPINLOCK(ekcfi_tbl_lock);

static DEFINE_PER_CPU(bool, in_ekcfi_check);

// nopl   0x8(%rax,%rax,1)
//static const unsigned char ekcfi_nop[] = { 0x0f, 0x1f, 0x44, 0x00, 0x08 };

// nopl   0x0(%rax,%rax,1)
static const unsigned char ekcfi_nop[] = { 0x0f, 0x1f, 0x44, 0x00, 0x00 };

// Kernel text poking APIs we have to use intrusively
static void(__rcu *ekcfi_text_poke_queue)(void *, const void *, size_t,
					  const void *) __read_mostly;
static void(__rcu *ekcfi_text_poke_finish)(void) __read_mostly;
// points to text_mutex, thus safe
static struct mutex __rcu *ekcfi_text_mutex __read_mostly;

// Support single BPF prog for now
static struct bpf_prog __rcu *ekcfi_prog;
// Stands in for regs when the program doesn't walk the stack; never written.
static struct pt_regs ekcfi_dummy_regs;

// Trampoline
extern void ekcfi_tramp_64(void);

extern void htab_set_ro(struct bpf_map *map);
extern void htab_set_rw(struct bpf_map *map);
extern int htab_map_get_next_key(struct bpf_map *map, void *key,
				 void *next_key);
extern void *htab_of_map_lookup_elem(struct bpf_map *map, void *key);

// Not really extern, since this is in the current TU */
extern char ekcfi_call_prog[];

static unsigned int ekcfi_call_bpf_nop(const void *ctx,
				       const struct bpf_insn *insnsi);

DEFINE_STATIC_CALL(ekcfi_call_bpf, ekcfi_call_bpf_nop);

static inline const char *ekcfi_nop_replace(void)
{
	return ekcfi_nop;
}

static inline const char *ekcfi_call_replace(unsigned long addr,
						 unsigned long target)
{
	return text_gen_insn(CALL_INSN_OPCODE, (void *)addr, (void *)target);
}

static inline void __ekcfi_make_call(unsigned long addr, unsigned long target)
{
	const char *new;
	new = ekcfi_call_replace(addr, target);

	rcu_dereference(ekcfi_text_poke_queue)((void *)addr, new,
						   EKCFI_PATCH_SIZE, NULL);
	rcu_dereference(ekcfi_text_poke_finish)();
}

static inline void __ekcfi_make_nop(unsigned long addr)
{
	const char *new;
	new = ekcfi_nop_replace();

	rcu_dereference(ekcfi_text_poke_queue)((void *)addr, new,
						   EKCFI_PATCH_SIZE, NULL);
	rcu_dereference(ekcfi_text_poke_finish)();
}

static inline void ekcfi_make_call(unsigned long addr, unsigned long target)
{
	mutex_lock(rcu_dereference(ekcfi_text_mutex));
	__ekcfi_make_call(addr, target);
	mutex_unlock(rcu_dereference(ekcfi_text_mutex));
}

static inline void ekcfi_make_nop(unsigned long addr)
{
	mutex_lock(rcu_dereference(ekcfi_text_mutex));
	__ekcfi_make_nop(addr);
	mutex_unlock(rcu_dereference(ekcfi_text_mutex));
}

static int ekcfi_load_tbl(u64 *addrs, u64 len)
{
	int ret = 0;
	unsigned long flags;
	struct ekcfi_tbl *et;

	spin_lock_irqsave(&ekcfi_tbl_lock, flags);

	// At this point, prevent table from changing after init
	if (rcu_access_pointer(ekcfi_tbl)) {
		ret = -EPERM;
		goto out_unlock;
	}

	et = kzalloc(sizeof(*et), GFP_KERNEL);
	if (!et) {
		ret = -ENOMEM;
		goto out_unlock;
	}

	et->ekcfi_data = vzalloc(sizeof(u64) * len);
	if (!et->ekcfi_data) {
		ret = -ENOMEM;
		goto out_vmalloc_err;
	}

	if (copy_from_user(et->ekcfi_data, addrs, sizeof(u64) * len)) {
		ret = -EFAULT;
		goto out_copy_err;
	}
	et->len = len;

	rcu_assign_pointer(ekcfi_tbl, et);

	spin_unlock_irqrestore(&ekcfi_tbl_lock, flags);

	return 0;

out_copy_err:
	vfree(et->ekcfi_data);
out_vmalloc_err:
	kfree(et);
out_unlock:
	spin_unlock_irqrestore(&ekcfi_tbl_lock, flags);
	return ret;
}

static int ekcfi_unload_tbl(void)
{
	int ret = 0;
	unsigned long flags;
	struct ekcfi_tbl *et;

	spin_lock_irqsave(&ekcfi_tbl_lock, flags);

	et = rcu_dereference_protected(ekcfi_tbl,
		lockdep_is_held(&ekcfi_tbl_lock));

	if (!et) {
		ret = -ENOENT;
		goto out_unlock;
	}

	rcu_assign_pointer(ekcfi_tbl, NULL);

	vfree(et->ekcfi_data);
	kfree(et);

out_unlock:
	spin_unlock_irqrestore(&ekcfi_tbl_lock, flags);
	return ret;
}

static int ekcfi_cmp_addr(const void *a, const void *b)
{
	u64 lhs = *(u64 *)a;
	u64 rhs = *(u64 *)b;

	if (lhs < rhs)
		return -1;
	else if (lhs > rhs)
		return 1;
	else
		return 0;
}

/* Caller needs to hold rcu_read_lock */
static inline bool __ekcfi_initialized(void)
{
	return rcu_access_pointer(ekcfi_tbl) &&
		rcu_access_pointer(ekcfi_text_poke_queue) &&
		rcu_access_pointer(ekcfi_text_poke_finish) &&
		rcu_access_pointer(ekcfi_text_mutex);
}

static int ekcfi_enable_entry(u64 addr)
{
	u64 target_addr;
	u64 *search_result;
	int ret = 0;
	struct ekcfi_tbl *et;

	rcu_read_lock();

	if (!__ekcfi_initialized()) {
		ret = -EINVAL;
		goto out;
	}

	et = rcu_dereference(ekcfi_tbl);

	search_result = __inline_bsearch(&addr, et->ekcfi_data, et->len,
					 sizeof(u64), ekcfi_cmp_addr);

	if (!search_result) {
		ret = -EINVAL;
		goto out;
	}

	target_addr = *search_result;

	ekcfi_make_call(target_addr, (unsigned long)ekcfi_tramp_64);

out:
	rcu_read_unlock();
	return ret;
}

static int ekcfi_enable_all(void)
{
	int i;
	int ret = 0;
	struct ekcfi_tbl *et;

	rcu_read_lock();

	if (!__ekcfi_initialized()) {
		ret = -EINVAL;
		goto out;
	}

	et = rcu_dereference(ekcfi_tbl);

	for (i = 0; i < et->len; i++)
		ekcfi_make_call(et->ekcfi_data[i], (unsigned long)ekcfi_tramp_64);

out:
	rcu_read_unlock();
	return ret;
}

static int ekcfi_disable_all(void)
{
	int i;
	int ret = 0;
	struct ekcfi_tbl *et;

	rcu_read_lock();

	if (!__ekcfi_initialized()) {
		ret = -EINVAL;
		goto out;
	}

	et = rcu_dereference(ekcfi_tbl);

	for (i = 0; i < et->len; i++)
		ekcfi_make_nop(et->ekcfi_data[i]);

out:
	rcu_read_unlock();
	return ret;
}


static int ekcfi_define_sym(u64 poke_queue_addr, u64 poke_finish_addr,
				u64 text_mutex_addr)
{
	int ret = 0;
	unsigned long flags;

	spin_lock_irqsave(&ekcfi_tbl_lock, flags);

	if (rcu_access_pointer(ekcfi_text_poke_queue) ||
		rcu_access_pointer(ekcfi_text_poke_finish) ||
		rcu_access_pointer(ekcfi_text_mutex)) {
		ret = -EPERM;
		goto out_unlock;
	}

	rcu_assign_pointer(ekcfi_text_poke_queue, poke_queue_addr);
	rcu_assign_pointer(ekcfi_text_poke_finish, poke_finish_addr);
	rcu_assign_pointer(ekcfi_text_mutex, text_mutex_addr);

out_unlock:
	spin_unlock_irqrestore(&ekcfi_tbl_lock, flags);
	return ret;
}

static void ekcfi_hash_of_maps_set_ro(struct bpf_map *map)
{
	u32 *key = NULL;
	u32 next_key;
	while (!htab_map_get_next_key(map, key, &next_key)) {
		struct bpf_map *inner = NULL;
		key = &next_key;
		inner = htab_of_map_lookup_elem(map, key);
		if (!inner) {
			pr_err("caller ffffffff%x not found in map\n", *key);
			continue;
		}

		if (inner->map_type != BPF_MAP_TYPE_HASH) {
			pr_err("caller ffffffff%x does not use a hash map\n", *key);
			continue;
		}

		if (!(inner->map_flags & BPF_F_RDONLY_MAPPING))
			pr_err("caller ffffffff%x does not have BPF_F_RDONLY_MAPPING", *key);
		else
			htab_set_ro(inner);
	}
}

static void ekcfi_hash_of_maps_set_rw(struct bpf_map *map)
{
	u32 *key = NULL;
	u32 next_key;
	while (!htab_map_get_next_key(map, key, &next_key)) {
		struct bpf_map *inner = NULL;
		key = &next_key;
		inner = htab_of_map_lookup_elem(map, key);
		if (!inner) {
			pr_err("caller ffffffff%x not found in map\n", *key);
			continue;
		}

		if (inner->map_type != BPF_MAP_TYPE_HASH) {
			pr_err("caller ffffffff%x does not use a hash map\n", *key);
			continue;
		}

		if (!(inner->map_flags & BPF_F_RDONLY_MAPPING))
			pr_err("caller ffffffff%x does not have BPF_F_RDONLY_MAPPING", *key);
		else
			htab_set_rw(inner);
	}
}

static void ekcfi_maps_set_ro(struct bpf_prog *prog)
{
	for (int i = 0; i < prog->aux->used_map_cnt; i++) {
		struct bpf_map *map = prog->aux->used_maps[i];
		if (map->map_flags & BPF_F_RDONLY_MAPPING) {
			if (map->map_type == BPF_MAP_TYPE_HASH_OF_MAPS)
				ekcfi_hash_of_maps_set_ro(map);
			else if (map->map_type == BPF_MAP_TYPE_HASH)
				htab_set_ro(map);
		}
	}
}

static void ekcfi_maps_set_rw(struct bpf_prog *prog)
{
	for (int i = 0; i < prog->aux->used_map_cnt; i++) {
		struct bpf_map *map = prog->aux->used_maps[i];
		if (map->map_flags & BPF_F_RDONLY_MAPPING) {
			if (map->map_type == BPF_MAP_TYPE_HASH_OF_MAPS)
				ekcfi_hash_of_maps_set_rw(map);
			else if (map->map_type == BPF_MAP_TYPE_HASH)
				htab_set_rw(map);
		}
	}
}

static int ekcfi_attach_bpf(u32 prog_fd)
{
	int ret = 0;
	unsigned long flags;
	struct bpf_prog *prog;

	// We are going to hold this refcnt
	prog = bpf_prog_get_type_dev(prog_fd, BPF_PROG_TYPE_TRACEPOINT, false);
	if (IS_ERR(prog))
		return PTR_ERR(prog);

	ekcfi_maps_set_ro(prog);

	// Technically we need a lock for our nop and prog ptr all together
	// but let's just make it work for now
	static_call_update(ekcfi_call_bpf, prog->bpf_func);

	spin_lock_irqsave(&ekcfi_tbl_lock, flags);

	// For now do not allow updating attached prog
	if (rcu_access_pointer(ekcfi_prog)) {
		ret = -EPERM;
		goto err_unlock;
	}

	rcu_assign_pointer(ekcfi_prog, prog);
	spin_unlock_irqrestore(&ekcfi_tbl_lock, flags);

	return 0;

err_unlock:
	spin_unlock_irqrestore(&ekcfi_tbl_lock, flags);
	static_call_update(ekcfi_call_bpf, ekcfi_call_bpf_nop);
	ekcfi_maps_set_rw(prog);
	return ret;
}

static int ekcfi_detach_bpf(void)
{
	int ret = 0;
	unsigned long flags;
	struct bpf_prog *prog;

	spin_lock_irqsave(&ekcfi_tbl_lock, flags);

	prog = rcu_dereference_protected(ekcfi_prog,
			lockdep_is_held(&ekcfi_tbl_lock));

	// Nonexistent program
	if (!prog) {
		ret = -ENOENT;
		goto out_unlock;
	}

	rcu_assign_pointer(ekcfi_prog, NULL);
	spin_unlock_irqrestore(&ekcfi_tbl_lock, flags);

	static_call_update(ekcfi_call_bpf, ekcfi_call_bpf_nop);
	ekcfi_maps_set_rw(prog);
	bpf_prog_put(prog);

	return 0;

out_unlock:
	spin_unlock_irqrestore(&ekcfi_tbl_lock, flags);
	return ret;
}

static long ekcfi_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	union ekcfi_attr kattr = { 0 };
	union ekcfi_attr *attr = (union ekcfi_attr *)arg;
	int ret;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	if (copy_from_user(&kattr, attr, sizeof(kattr)))
		return -EFAULT;

	switch (cmd) {
	case EKCFI_LOAD_TBL:
		ret = ekcfi_load_tbl(kattr.addrs, kattr.len);
		break;

	case EKCFI_ENABLE_ENTRY:
		ret = ekcfi_enable_entry(kattr.target_addr);
		break;

	case EKCFI_ENABLE_ALL:
		ret = ekcfi_enable_all();
		break;

	case EKCFI_DEFINE_SYM:
		ret = ekcfi_define_sym(kattr.poke_queue_addr,
					   kattr.poke_finish_addr,
					   kattr.text_mutex_addr);
		break;

	case EKCFI_ATTACH_BPF:
		ret = ekcfi_attach_bpf(kattr.prog_fd);
		break;

	case EKCFI_DETACH_BPF:
		ret = ekcfi_detach_bpf();
		break;

	case EKCFI_DISABLE_ALL:
		ret = ekcfi_disable_all();
		break;

	default:
		ret = -EINVAL;
		break;
	}

	return ret;
}

static unsigned int ekcfi_call_bpf_nop(const void *ctx,
				       const struct bpf_insn *insnsi)
{
	return EKCFI_RET_ALLOW;
}

int __nocfi noinstr ekcfi_check(u64 caller, u64 callee)
{
	struct ekcfi_ctx ctx;
	struct bpf_prog *prog;
	struct pt_regs regs;
	unsigned ret;

	if (!in_task() || !current->pid)
		return 0;

	preempt_disable();

	// Prevent recursion
	if (this_cpu_read(in_ekcfi_check))
		goto out_preempt_enable;

	this_cpu_write(in_ekcfi_check, true);

	rcu_read_lock();

	// Make sure we do have a prog to run
	prog = rcu_dereference(ekcfi_prog);
	if (!prog)
		goto out_unlock;

	// Only bpf_get_stack{,id} unwind from regs (the verifier sets call_get_stack)
	if (unlikely(prog->call_get_stack)) {
		memset(&regs, 0, sizeof(regs));
		perf_fetch_caller_regs(&regs);
		ctx.regs = &regs;
	} else {
		ctx.regs = &ekcfi_dummy_regs;
	}
	ctx.caller = caller;
	ctx.callee = callee;

	// Call eBPF prog
	// Not need for migrate_disable -- we already have preempt_disable
	ret = static_call(ekcfi_call_bpf)(&ctx, prog->insnsi);

	// If we need to panic, we do it before clearing in_ekcfi_check to
	// prevent entering this hook again during panic
	if (unlikely(ret == EKCFI_RET_PANIC))
		panic("eKCFI failure at 0x%llx (target: 0x%llx)\n", caller, callee);

out_unlock:
	rcu_read_unlock();
	this_cpu_write(in_ekcfi_check, false);
out_preempt_enable:
	preempt_enable();
	return 0;
}

// file_operations for proc-fs
static const struct proc_ops ekcfi_fops = {
	.proc_flags = PROC_ENTRY_PERMANENT,
	.proc_ioctl = ekcfi_ioctl
};

int __init ekcfi_init(void)
{
	if (!proc_create(EKCFI_FILE_NAME, 0600, NULL, &ekcfi_fops))
		return -ENOMEM;

	return 0;
}

void __exit ekcfi_exit(void)
{
	remove_proc_entry(EKCFI_FILE_NAME, NULL);
	ekcfi_detach_bpf();
	ekcfi_disable_all();
	ekcfi_unload_tbl();
}

// Register init and exit funtions
module_init(ekcfi_init);
module_exit(ekcfi_exit);
