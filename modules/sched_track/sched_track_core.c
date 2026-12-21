// sched_track — F-006 (sched_ext) observability baseline for BACKPORT-7.4.
//
// 5.10 vendor has no sched_ext/BPF scheduler infrastructure. This module
// hooks the real scheduling core (finish_task_switch, __schedule) and keeps
// exact switch counts plus the last outgoing task pointer/comm, measuring
// the baseline a sched_ext source port would have to beat. No scheduling
// behavior is changed.
//
// Control surface: read /proc/sched_track; write "0" to reset counters.
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/atomic.h>
#include <linux/sched.h>
#include <linux/string.h>

typedef unsigned long (*kallsyms_fn)(const char *);
typedef struct proc_dir_entry *(*proc_create_fn)(const char *, umode_t,
	struct proc_dir_entry *, const struct proc_ops *);
typedef void (*proc_remove_fn)(struct proc_dir_entry *);
typedef long (*srb_fn)(void __user *, size_t, loff_t *, const void *, size_t);
typedef long (*swb_fn)(void *, size_t, loff_t *, const void __user *, size_t);

static kallsyms_fn kln_fn;
static proc_remove_fn k_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *pde;

static atomic_long_t c_finish = ATOMIC_LONG_INIT(0);
static atomic_long_t c_sched = ATOMIC_LONG_INIT(0);
static atomic_long_t c_unresolved = ATOMIC_LONG_INIT(0);
static unsigned long last_prev;
static char last_comm[TASK_COMM_LEN];
static int reg_finish, reg_sched;
static struct kprobe kp_finish, kp_sched;

static char kbuf[512];
static char *kp, *kend = kbuf + sizeof(kbuf) - 1;
static DEFINE_MUTEX(kbuf_lock);
static void putc(char c) { if (kp < kend) *kp++ = c; *kp = 0; }
static void put(const char *s) { while (*s) putc(*s++); }
static void puthex(unsigned long v)
{
	int sh, st = 0;
	put("0x");
	for (sh = (int)(sizeof(unsigned long) * 8) - 4; sh >= 0; sh -= 4) {
		unsigned n = (v >> sh) & 0xf;
		char c = n < 10 ? ('0' + n) : ('a' + n - 10);
		if (!st && c == '0' && sh) continue;
		st = 1; putc(c);
	}
}
static void putdec(long v)
{
	unsigned long u = v < 0 ? (unsigned long)-v : (unsigned long)v, d = 1;
	if (v < 0) putc('-');
	while (u / d >= 10) d *= 10;
	while (d) { putc(('0' + (u / d) % 10)); d /= 10; }
}

static unsigned long sym_addr(const char *name)
{
	struct kprobe k = { .symbol_name = name };
	unsigned long a = 0;
	if (register_kprobe(&k) == 0) { a = (unsigned long)k.addr; unregister_kprobe(&k); }
	return a;
}
static unsigned long kln(const char *name) { return kln_fn ? kln_fn(name) : sym_addr(name); }

static int h_finish(struct kprobe *p, struct pt_regs *r)
{
	atomic_long_inc(&c_finish);
	last_prev = (unsigned long)r->regs[0];
	strncpy(last_comm, current->comm, TASK_COMM_LEN - 1);
	last_comm[TASK_COMM_LEN - 1] = '\0';
	return 0;
}
static int h_sched(struct kprobe *p, struct pt_regs *r)
{
	atomic_long_inc(&c_sched);
	return 0;
}

static int reg_one(struct kprobe *kp, const char *sym, kprobe_pre_handler_t h)
{
	unsigned long a = kln(sym);
	if (!a) {
		pr_err("sched_track: %s unresolved\n", sym);
		atomic_long_inc(&c_unresolved);
		return 0;
	}
	kp->addr = (kprobe_opcode_t *)a;
	kp->pre_handler = h;
	if (register_kprobe(kp)) {
		pr_err("sched_track: %s register failed\n", sym);
		return 0;
	}
	return 1;
}

static ssize_t s_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	(void)f;
	mutex_lock(&kbuf_lock);
	kp = kbuf;
	put("sched_track finish_switch="); putdec((long)atomic_long_read(&c_finish));
	put(" schedule="); putdec((long)atomic_long_read(&c_sched));
	put(" unresolved="); putdec((long)atomic_long_read(&c_unresolved));
	put("\nlast_prev="); puthex(last_prev);
	put(" last_comm="); put(last_comm[0] ? last_comm : "(none)");
	put("\nhooks finish="); putdec(reg_finish);
	put(" sched="); putdec(reg_sched);
	put("\nwrite 0=reset counters\n");
	if (!k_srb) { mutex_unlock(&kbuf_lock); return -EIO; }
	{
		long ret = k_srb(buf, len, off, kbuf, (size_t)(kp - kbuf));
		mutex_unlock(&kbuf_lock);
		return ret;
	}
}

static ssize_t s_write(struct file *f, const char __user *ubuf, size_t len, loff_t *pp)
{
	char tmp[8]; long n;
	(void)f;
	if (!k_swb) return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0) return (ssize_t)len;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	if (tmp[0] == '0') {
		atomic_long_set(&c_finish, 0);
		atomic_long_set(&c_sched, 0);
		last_prev = 0;
		last_comm[0] = '\0';
	}
	return (ssize_t)len;
}

static const struct proc_ops s_pops = { .proc_read = s_read, .proc_write = s_write };

static int __init st_init(void)
{
	proc_create_fn pcreate;
	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) { pr_err("sched_track: no kallsyms_lookup_name\n"); return -ENOENT; }
	k_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");
	reg_finish = reg_one(&kp_finish, "finish_task_switch", h_finish);
	reg_sched = reg_one(&kp_sched, "__schedule", h_sched);
	if (pcreate && k_srb)
		pde = pcreate("sched_track", 0644, NULL, &s_pops);
	pr_err("sched_track: ready hooks finish=%d sched=%d proc=%d\n",
	       reg_finish, reg_sched, pde != NULL);
	return 0;
}

static void __exit st_exit(void)
{
	if (reg_finish) unregister_kprobe(&kp_finish);
	if (reg_sched) unregister_kprobe(&kp_sched);
	if (pde && k_remove) k_remove(pde);
	pr_err("sched_track: exit\n");
}

module_init(st_init);
module_exit(st_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-006 scheduler switch counters via kprobes (BACKPORT-7.4; sched_ext baseline)");
MODULE_AUTHOR("h2");
