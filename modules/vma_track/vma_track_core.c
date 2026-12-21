// vma_track — F-002 (VMA rework) runtime observability for BACKPORT-7.4.
//
// 5.10 predates the mm/vma.c rework: VMAs live in mm/mmap.c. This module
// hooks the three lifecycle entry points (do_mmap, do_munmap/__do_munmap,
// exit_mmap) and keeps exact counters plus the last mm/pid, so a future
// source port has a measured baseline. No VMA behavior is changed.
//
// Control surface: read /proc/vma_track for counters; write "0" to reset.
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/atomic.h>
#include <linux/sched.h>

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

static atomic_long_t c_mmap = ATOMIC_LONG_INIT(0);
static atomic_long_t c_munmap = ATOMIC_LONG_INIT(0);
static atomic_long_t c_exitmm = ATOMIC_LONG_INIT(0);
static atomic_long_t c_unresolved = ATOMIC_LONG_INIT(0);
static unsigned long last_mm;
static int last_pid;
static int reg_mmap, reg_munmap, reg_munmap2, reg_exitmm;
static struct kprobe kp_mmap, kp_munmap, kp_munmap2, kp_exitmm;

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

static int h_mmap(struct kprobe *p, struct pt_regs *r)
{
	atomic_long_inc(&c_mmap);
	last_mm = (unsigned long)current->mm;
	last_pid = current->pid;
	return 0;
}
static int h_munmap(struct kprobe *p, struct pt_regs *r)
{
	atomic_long_inc(&c_munmap);
	return 0;
}
static int h_exitmm(struct kprobe *p, struct pt_regs *r)
{
	atomic_long_inc(&c_exitmm);
	return 0;
}

static int reg_one(struct kprobe *kp, const char *sym, kprobe_pre_handler_t h)
{
	unsigned long a = kln(sym);
	if (!a) {
		pr_err("vma_track: %s unresolved\n", sym);
		atomic_long_inc(&c_unresolved);
		return 0;
	}
	kp->addr = (kprobe_opcode_t *)a;
	kp->pre_handler = h;
	if (register_kprobe(kp)) {
		pr_err("vma_track: %s register failed\n", sym);
		return 0;
	}
	return 1;
}

static ssize_t v_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	(void)f;
	mutex_lock(&kbuf_lock);
	kp = kbuf;
	put("vma_track do_mmap="); putdec((long)atomic_long_read(&c_mmap));
	put(" do_munmap="); putdec((long)atomic_long_read(&c_munmap));
	put(" exit_mmap="); putdec((long)atomic_long_read(&c_exitmm));
	put(" unresolved="); putdec((long)atomic_long_read(&c_unresolved));
	put("\nlast_mm="); puthex(last_mm);
	put(" last_pid="); putdec(last_pid);
	put("\nhooks mmap="); putdec(reg_mmap);
	put(" munmap="); putdec(reg_munmap);
	put(" munmap2="); putdec(reg_munmap2);
	put(" exitmm="); putdec(reg_exitmm);
	put("\nwrite 0=reset counters\n");
	if (!k_srb) { mutex_unlock(&kbuf_lock); return -EIO; }
	{
		long ret = k_srb(buf, len, off, kbuf, (size_t)(kp - kbuf));
		mutex_unlock(&kbuf_lock);
		return ret;
	}
}

static ssize_t v_write(struct file *f, const char __user *ubuf, size_t len, loff_t *pp)
{
	char tmp[8]; long n;
	(void)f;
	if (!k_swb) return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0) return (ssize_t)len;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	if (tmp[0] == '0') {
		atomic_long_set(&c_mmap, 0);
		atomic_long_set(&c_munmap, 0);
		atomic_long_set(&c_exitmm, 0);
		last_mm = 0; last_pid = 0;
	}
	return (ssize_t)len;
}

static const struct proc_ops v_pops = { .proc_read = v_read, .proc_write = v_write };

static int __init vmatrk_init(void)
{
	proc_create_fn pcreate;
	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) { pr_err("vma_track: no kallsyms_lookup_name\n"); return -ENOENT; }
	k_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");

	reg_mmap = reg_one(&kp_mmap, "do_mmap", h_mmap);
	reg_munmap = reg_one(&kp_munmap, "do_munmap", h_munmap);
	if (!reg_munmap)
		reg_munmap = reg_one(&kp_munmap, "__do_munmap", h_munmap);
	/* Vendor 5.10 routes the munmap syscall through __do_munmap directly;
	 * hook it as well so both entry styles are counted. */
	reg_munmap2 = reg_one(&kp_munmap2, "__do_munmap", h_munmap);
	reg_exitmm = reg_one(&kp_exitmm, "exit_mmap", h_exitmm);

	if (pcreate && k_srb)
		pde = pcreate("vma_track", 0644, NULL, &v_pops);
	pr_err("vma_track: ready hooks=%d/%d/%d proc=%d\n",
	       reg_mmap, reg_munmap, reg_exitmm, pde != NULL);
	return 0;
}

static void __exit vmatrk_exit(void)
{
	if (reg_mmap) unregister_kprobe(&kp_mmap);
	if (reg_munmap) unregister_kprobe(&kp_munmap);
	if (reg_munmap2) unregister_kprobe(&kp_munmap2);
	if (reg_exitmm) unregister_kprobe(&kp_exitmm);
	if (pde && k_remove) k_remove(pde);
	pr_err("vma_track: exit\n");
}

module_init(vmatrk_init);
module_exit(vmatrk_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-002 VMA lifecycle counters via kprobes (BACKPORT-7.4 runtime entry)");
MODULE_AUTHOR("h2");
