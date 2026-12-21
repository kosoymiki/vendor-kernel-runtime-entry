// alloc_tag — F-004 (alloc_tag) runtime side table for BACKPORT-7.4.
//
// 5.10 has no alloc_tag/page_ext tagging ABI. This module implements the
// runtime-entry equivalent: kprobes on __alloc_pages/__free_pages hash the
// caller return address (pt_regs x30) into a 64-slot side table and count
// allocations/frees per caller slot, by order class too. A future source
// port can swap the side table for real alloc_tag storage with the same
// accounting shape. No allocation behavior is changed.
//
// Control surface: read /proc/alloc_tag for counters; write "0" to reset.
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/atomic.h>

typedef unsigned long (*kallsyms_fn)(const char *);
typedef struct proc_dir_entry *(*proc_create_fn)(const char *, umode_t,
	struct proc_dir_entry *, const struct proc_ops *);
typedef void (*proc_remove_fn)(struct proc_dir_entry *);
typedef long (*srb_fn)(void __user *, size_t, loff_t *, const void *, size_t);
typedef long (*swb_fn)(void *, size_t, loff_t *, const void __user *, size_t);

#define SLOTS 64
static kallsyms_fn kln_fn;
static proc_remove_fn k_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *pde;

static atomic_long_t c_alloc = ATOMIC_LONG_INIT(0);
static atomic_long_t c_free = ATOMIC_LONG_INIT(0);
static atomic_long_t c_unresolved = ATOMIC_LONG_INIT(0);
static atomic_long_t slot_alloc[SLOTS];
static atomic_long_t slot_free[SLOTS];
static atomic_long_t ord_cnt[11];
static unsigned long slot_lr[SLOTS];
static unsigned long last_lr, last_order;
static int reg_alloc, reg_free;
static struct kprobe kp_alloc, kp_free;

static char kbuf[1024];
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

static unsigned int slot_of(unsigned long lr)
{
	return (unsigned int)((lr >> 4) ^ (lr >> 12)) & (SLOTS - 1);
}

static int h_alloc(struct kprobe *p, struct pt_regs *r)
{
	unsigned long lr = (unsigned long)r->regs[30];
	unsigned int s = slot_of(lr);
	atomic_long_inc(&c_alloc);
	atomic_long_inc(&slot_alloc[s]);
	if ((unsigned long)r->regs[1] <= 10)
		atomic_long_inc(&ord_cnt[(unsigned long)r->regs[1]]);
	slot_lr[s] = lr;
	last_lr = lr;
	last_order = (unsigned long)r->regs[1];
	return 0;
}
static int h_free(struct kprobe *p, struct pt_regs *r)
{
	unsigned long lr = (unsigned long)r->regs[30];
	unsigned int s = slot_of(lr);
	atomic_long_inc(&c_free);
	atomic_long_inc(&slot_free[s]);
	return 0;
}

static int reg_one(struct kprobe *kp, const char *sym, kprobe_pre_handler_t h)
{
	unsigned long a = kln(sym);
	if (!a) {
		pr_err("alloc_tag: %s unresolved\n", sym);
		atomic_long_inc(&c_unresolved);
		return 0;
	}
	kp->addr = (kprobe_opcode_t *)a;
	kp->pre_handler = h;
	if (register_kprobe(kp)) {
		pr_err("alloc_tag: %s register failed\n", sym);
		return 0;
	}
	return 1;
}

static ssize_t a_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	int i, best = -1;
	long bestv = -1;
	(void)f;
	mutex_lock(&kbuf_lock);
	kp = kbuf;
	put("alloc_tag allocs="); putdec((long)atomic_long_read(&c_alloc));
	put(" frees="); putdec((long)atomic_long_read(&c_free));
	put(" unresolved="); putdec((long)atomic_long_read(&c_unresolved));
	put("\nlast_lr="); puthex(last_lr);
	put(" last_order="); putdec((long)last_order);
	put("\nslots (nonzero):\n");
	for (i = 0; i < SLOTS; i++) {
		long av = (long)atomic_long_read(&slot_alloc[i]);
		long fv = (long)atomic_long_read(&slot_free[i]);
		if (av > bestv) { bestv = av; best = i; }
		if (!av && !fv) continue;
		put(" slot="); putdec(i);
		put(" lr="); puthex(slot_lr[i]);
		put(" alloc="); putdec(av);
		put(" free="); putdec(fv);
		put("\n");
	}
	put("orders:");
	for (i = 0; i <= 10; i++) {
		long ov = (long)atomic_long_read(&ord_cnt[i]);
		if (!ov) continue;
		put(" ");
		putdec(i);
		put("=");
		putdec(ov);
	}
	put("\n");
	if (best >= 0) {
		put("top_slot="); putdec(best);
		put(" top_alloc="); putdec(bestv);
		put("\n");
	}
	put("write 0=reset counters\n");
	if (!k_srb) { mutex_unlock(&kbuf_lock); return -EIO; }
	{
		long ret = k_srb(buf, len, off, kbuf, (size_t)(kp - kbuf));
		mutex_unlock(&kbuf_lock);
		return ret;
	}
}

static ssize_t a_write(struct file *f, const char __user *ubuf, size_t len, loff_t *pp)
{
	char tmp[8]; long n; int i;
	(void)f;
	if (!k_swb) return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0) return (ssize_t)len;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	if (tmp[0] == '0') {
		atomic_long_set(&c_alloc, 0);
		atomic_long_set(&c_free, 0);
		for (i = 0; i < SLOTS; i++) {
			atomic_long_set(&slot_alloc[i], 0);
			atomic_long_set(&slot_free[i], 0);
			slot_lr[i] = 0;
		}
		for (i = 0; i <= 10; i++)
			atomic_long_set(&ord_cnt[i], 0);
		last_lr = 0; last_order = 0;
	}
	return (ssize_t)len;
}

static const struct proc_ops a_pops = { .proc_read = a_read, .proc_write = a_write };

static int __init at_init(void)
{
	proc_create_fn pcreate;
	int i;
	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) { pr_err("alloc_tag: no kallsyms_lookup_name\n"); return -ENOENT; }
	k_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");
	for (i = 0; i < SLOTS; i++) {
		atomic_long_set(&slot_alloc[i], 0);
		atomic_long_set(&slot_free[i], 0);
	}
	reg_alloc = reg_one(&kp_alloc, "__alloc_pages_nodemask", h_alloc);
	if (!reg_alloc)
		reg_alloc = reg_one(&kp_alloc, "__alloc_pages", h_alloc);
	reg_free = reg_one(&kp_free, "__free_pages", h_free);
	if (pcreate && k_srb)
		pde = pcreate("alloc_tag", 0644, NULL, &a_pops);
	pr_err("alloc_tag: ready hooks alloc=%d free=%d proc=%d\n",
	       reg_alloc, reg_free, pde != NULL);
	return 0;
}

static void __exit at_exit(void)
{
	if (reg_alloc) unregister_kprobe(&kp_alloc);
	if (reg_free) unregister_kprobe(&kp_free);
	if (pde && k_remove) k_remove(pde);
	pr_err("alloc_tag: exit\n");
}

module_init(at_init);
module_exit(at_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-004 alloc_tag side-table caller accounting via kprobes (BACKPORT-7.4)");
MODULE_AUTHOR("h2");
