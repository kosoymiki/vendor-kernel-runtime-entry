// vma_wrap — F-002 deep entry point for BACKPORT-7.4 (VMA rework).
//
// Design note (2026-12-21): the first implementation patched do_mmap with
// a copied-prologue trampoline via aarch64_insn_patch_text. On QEMU (1 CPU)
// it passed; on the real SMP device the attach hard-hung the system with
// no panic trace. The entry point was therefore redesigned: this module now
// uses a kretprobe on do_mmap — entry_handler captures the arguments into a
// shadow slot, ret_handler fills in the return address. Zero text patching,
// reversible unregister.
//
// ABI (vendor 5.10 mm/mmap.c:1476):
//   do_mmap(file=x0, addr=x1, len=x2, prot=x3, flags=x4, pgoff=x5, ...)
//
// Attach is explicit and opt-in: load with allow_patch=1, then write "1" to
// register the return probe; write "0" to unregister and reset. Default load
// state is detached (no probe registered).
//
// Concurrency: slots are claimed with atomic_inc_return; each slot carries a
// sequence word (odd while being written, even when published) so the reader
// never shows a torn entry.
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include <linux/atomic.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/mutex.h>

typedef unsigned long (*kallsyms_fn)(const char *);
typedef struct proc_dir_entry *(*proc_create_fn)(const char *, umode_t,
	struct proc_dir_entry *, const struct proc_ops *);
typedef void (*proc_remove_fn)(struct proc_dir_entry *);
typedef long (*srb_fn)(void __user *, size_t, loff_t *, const void *, size_t);
typedef long (*swb_fn)(void *, size_t, loff_t *, const void __user *, size_t);

#define SHADOW_N 64
struct shadow_vma {
	unsigned long addr, len, prot, flags, ret;
	int pid;
	char comm[TASK_COMM_LEN];
	unsigned int seq;
};

static kallsyms_fn kln_fn;
static proc_remove_fn k_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *pde;

static int attached;
static int allow_patch;
module_param(allow_patch, int, 0644);
MODULE_PARM_DESC(allow_patch, "1 = allow /proc/vma_wrap writes to register the do_mmap return probe (default 0)");
static DEFINE_MUTEX(vw_mutex);

static atomic_long_t wrap_calls = ATOMIC_LONG_INIT(0);
static atomic_long_t patch_errors = ATOMIC_LONG_INIT(0);
static atomic_t shadow_next = ATOMIC_INIT(0);
static struct shadow_vma shadow[SHADOW_N];
static struct kretprobe krp;

struct vw_buf { char *p; char *end; char b[1024]; };
static void sb_c(struct vw_buf *s, char c) { if (s->p < s->end) *s->p++ = c; *s->p = 0; }
static void sb_s(struct vw_buf *s, const char *t) { while (*t) sb_c(s, *t++); }
static void sb_h(struct vw_buf *s, unsigned long v)
{
	int sh, st = 0;
	sb_s(s, "0x");
	for (sh = (int)(sizeof(unsigned long) * 8) - 4; sh >= 0; sh -= 4) {
		unsigned n = (v >> sh) & 0xf;
		char c = n < 10 ? ('0' + n) : ('a' + n - 10);
		if (!st && c == '0' && sh) continue;
		st = 1; sb_c(s, c);
	}
}
static void sb_d(struct vw_buf *s, long v)
{
	unsigned long u = v < 0 ? (unsigned long)-v : (unsigned long)v, d = 1;
	if (v < 0) sb_c(s, '-');
	while (u / d >= 10) d *= 10;
	while (d) { sb_c(s, ('0' + (u / d) % 10)); d /= 10; }
}
static unsigned long sym_addr(const char *name)
{
	struct kprobe k = { .symbol_name = name };
	unsigned long a = 0;
	if (register_kprobe(&k) == 0) { a = (unsigned long)k.addr; unregister_kprobe(&k); }
	return a;
}
static unsigned long kln(const char *name) { return kln_fn ? kln_fn(name) : sym_addr(name); }

static int kr_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	unsigned int slot = (unsigned int)atomic_inc_return(&shadow_next) & (SHADOW_N - 1);
	struct shadow_vma *e = &shadow[slot];

	*(unsigned int *)ri->data = slot;
	e->seq++;
	smp_wmb();
	e->addr = (unsigned long)regs->regs[1];
	e->len = (unsigned long)regs->regs[2];
	e->prot = (unsigned long)regs->regs[3];
	e->flags = (unsigned long)regs->regs[4];
	e->ret = 0;
	e->pid = current->pid;
	memcpy(e->comm, current->comm, TASK_COMM_LEN);
	e->comm[TASK_COMM_LEN - 1] = '\0';
	smp_wmb();
	e->seq++;
	return 0;
}

static int kr_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	unsigned int slot = *(unsigned int *)ri->data;
	struct shadow_vma *e;

	if (slot >= SHADOW_N)
		return 0;
	e = &shadow[slot];
	e->seq++;
	smp_wmb();
	e->ret = (unsigned long)regs->regs[0];
	smp_wmb();
	e->seq++;
	atomic_long_inc(&wrap_calls);
	return 0;
}

static int kr_attach(void)
{
	int rc;
	if (attached)
		return 0;
	rc = register_kretprobe(&krp);
	if (rc) {
		atomic_long_inc(&patch_errors);
		pr_err("vma_wrap: register_kretprobe failed rc=%d\n", rc);
		return rc;
	}
	attached = 1;
	return 0;
}

static int kr_detach(void)
{
	if (!attached)
		return 0;
	unregister_kretprobe(&krp);
	attached = 0;
	return 0;
}

static ssize_t w_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	struct vw_buf s;
	unsigned int i, shown = 0;
	(void)f;
	s.p = s.b; s.end = s.b + sizeof(s.b) - 1; *s.p = 0;
	sb_s(&s, "vma_wrap attached="); sb_d(&s, READ_ONCE(attached));
	sb_s(&s, " wraps="); sb_d(&s, (long)atomic_long_read(&wrap_calls));
	sb_s(&s, " errors="); sb_d(&s, (long)atomic_long_read(&patch_errors));
	sb_s(&s, " target="); sb_h(&s, (unsigned long)krp.kp.addr);
	sb_s(&s, "\nallow_patch="); sb_d(&s, allow_patch);
	sb_s(&s, " entry=kretprobe(do_mmap)\nshadow (most recent first):\n");
	for (i = 0; i < SHADOW_N && shown < 8; i++) {
		unsigned int idx = (atomic_read(&shadow_next) + SHADOW_N - 1 - i) % SHADOW_N;
		struct shadow_vma e, e2;
		unsigned int s1, s2;
		s1 = READ_ONCE(shadow[idx].seq);
		if (s1 & 1)
			continue;
		smp_rmb();
		memcpy(&e, &shadow[idx], sizeof(e));
		smp_rmb();
		s2 = READ_ONCE(shadow[idx].seq);
		if (s1 != s2)
			continue;
		e2 = e;
		if (!e2.len && !e2.addr && !e2.ret)
			continue;
		sb_s(&s, " pid="); sb_d(&s, e2.pid);
		sb_s(&s, " comm="); sb_s(&s, e2.comm[0] ? e2.comm : "?");
		sb_s(&s, " addr="); sb_h(&s, e2.addr);
		sb_s(&s, " len="); sb_d(&s, (long)e2.len);
		sb_s(&s, " prot="); sb_d(&s, (long)e2.prot);
		sb_s(&s, " flags="); sb_h(&s, e2.flags);
		sb_s(&s, " ret="); sb_h(&s, e2.ret);
		sb_s(&s, "\n");
		shown++;
	}
	sb_s(&s, "write 1=attach 0=detach\n");
	if (!k_srb) return -EIO;
	return k_srb(buf, len, off, s.b, (size_t)(s.p - s.b));
}

static ssize_t w_write(struct file *f, const char __user *ubuf, size_t len, loff_t *pp)
{
	char tmp[8]; long n; int rc;
	(void)f;
	if (!k_swb) return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0) return (ssize_t)len;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	mutex_lock(&vw_mutex);
	if (tmp[0] == '1') {
		if (!allow_patch) { mutex_unlock(&vw_mutex); return -EPERM; }
		rc = kr_attach();
		mutex_unlock(&vw_mutex);
		if (rc)
			return rc;
	} else if (tmp[0] == '0') {
		kr_detach();
		atomic_long_set(&wrap_calls, 0);
		atomic_set(&shadow_next, 0);
		memset(shadow, 0, sizeof(shadow));
		mutex_unlock(&vw_mutex);
	} else {
		mutex_unlock(&vw_mutex);
	}
	return (ssize_t)len;
}

static const struct proc_ops w_pops = { .proc_read = w_read, .proc_write = w_write };

static int __init vw_init(void)
{
	proc_create_fn pcreate;
	unsigned long a;
	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) { pr_err("vma_wrap: no kallsyms_lookup_name\n"); return -ENOENT; }
	k_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");
	a = kln("do_mmap");
	if (!a) {
		pr_err("vma_wrap: do_mmap unresolved\n");
		return -ENOENT;
	}
	memset(&krp, 0, sizeof(krp));
	krp.kp.addr = (kprobe_opcode_t *)a;
	krp.handler = kr_ret;
	krp.entry_handler = kr_entry;
	krp.data_size = sizeof(unsigned int);
	krp.maxactive = 64;
	if (pcreate && k_srb)
		pde = pcreate("vma_wrap", 0644, NULL, &w_pops);
	pr_err("vma_wrap: ready target=%px proc=%d attached=0 entry=kretprobe\n",
	       (void *)a, pde != NULL);
	return 0;
}

static void __exit vw_exit(void)
{
	mutex_lock(&vw_mutex);
	kr_detach();
	mutex_unlock(&vw_mutex);
	if (pde && k_remove) k_remove(pde);
	pr_err("vma_wrap: exit\n");
}

module_init(vw_init);
module_exit(vw_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-002 do_mmap kretprobe shadow VMA table (BACKPORT-7.4 deep entry)");
MODULE_AUTHOR("h2");
