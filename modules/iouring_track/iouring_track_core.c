// iouring_track — F-007 (io_uring features) observability for BACKPORT-7.4.
//
// 5.10 ships io_uring but is far behind 7.4 (no zcrx/PSD features). This
// module kprobes the syscall wrappers __arm64_sys_io_uring_enter/setup and
// counts submissions with last fd/to_submit/flags decoded from the saved
// user pt_regs. It never alters completions; it is the workload baseline a
// feature port must preserve.
//
// Control surface: read /proc/iouring_track; write "0" to reset counters.
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/atomic.h>
#include <linux/ptrace.h>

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

static atomic_long_t c_enter = ATOMIC_LONG_INIT(0);
static atomic_long_t c_setup = ATOMIC_LONG_INIT(0);
static atomic_long_t c_unresolved = ATOMIC_LONG_INIT(0);
static atomic_long_t sum_submit = ATOMIC_LONG_INIT(0);
static unsigned long last_fd, last_submit, last_flags, last_entries;
static int reg_enter, reg_setup;
static struct kprobe kp_enter, kp_setup;

static char kbuf[640];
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

static int h_enter(struct kprobe *p, struct pt_regs *r)
{
	struct pt_regs *uregs = (struct pt_regs *)(unsigned long)r->regs[0];
	atomic_long_inc(&c_enter);
	if (uregs) {
		last_fd = (unsigned long)uregs->regs[0];
		last_submit = (unsigned long)uregs->regs[1] & 0xffffffffUL;
		last_flags = (unsigned long)uregs->regs[3] & 0xffffffffUL;
		atomic_long_add((long)last_submit, &sum_submit);
	}
	return 0;
}
static int h_setup(struct kprobe *p, struct pt_regs *r)
{
	struct pt_regs *uregs = (struct pt_regs *)(unsigned long)r->regs[0];
	atomic_long_inc(&c_setup);
	if (uregs)
		last_entries = (unsigned long)uregs->regs[0] & 0xffffffffUL;
	return 0;
}

static int reg_one(struct kprobe *kp, const char *sym, kprobe_pre_handler_t h)
{
	unsigned long a = kln(sym);
	if (!a) {
		pr_err("iouring_track: %s unresolved\n", sym);
		atomic_long_inc(&c_unresolved);
		return 0;
	}
	kp->addr = (kprobe_opcode_t *)a;
	kp->pre_handler = h;
	if (register_kprobe(kp)) {
		pr_err("iouring_track: %s register failed\n", sym);
		return 0;
	}
	return 1;
}

static ssize_t i_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	(void)f;
	mutex_lock(&kbuf_lock);
	kp = kbuf;
	put("iouring_track enters="); putdec((long)atomic_long_read(&c_enter));
	put(" setups="); putdec((long)atomic_long_read(&c_setup));
	put(" unresolved="); putdec((long)atomic_long_read(&c_unresolved));
	put("\nsum_submit="); putdec((long)atomic_long_read(&sum_submit));
	put(" last_fd="); putdec((long)last_fd);
	put(" last_submit="); putdec((long)last_submit);
	put(" last_flags="); puthex(last_flags);
	put(" last_entries="); putdec((long)last_entries);
	put("\nhooks enter="); putdec(reg_enter);
	put(" setup="); putdec(reg_setup);
	put("\nwrite 0=reset counters\n");
	if (!k_srb) { mutex_unlock(&kbuf_lock); return -EIO; }
	{
		long ret = k_srb(buf, len, off, kbuf, (size_t)(kp - kbuf));
		mutex_unlock(&kbuf_lock);
		return ret;
	}
}

static ssize_t i_write(struct file *f, const char __user *ubuf, size_t len, loff_t *pp)
{
	char tmp[8]; long n;
	(void)f;
	if (!k_swb) return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0) return (ssize_t)len;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	if (tmp[0] == '0') {
		atomic_long_set(&c_enter, 0);
		atomic_long_set(&c_setup, 0);
		atomic_long_set(&sum_submit, 0);
		last_fd = last_submit = last_flags = last_entries = 0;
	}
	return (ssize_t)len;
}

static const struct proc_ops i_pops = { .proc_read = i_read, .proc_write = i_write };

static int __init ir_init(void)
{
	proc_create_fn pcreate;
	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) { pr_err("iouring_track: no kallsyms_lookup_name\n"); return -ENOENT; }
	k_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");
	reg_enter = reg_one(&kp_enter, "__arm64_sys_io_uring_enter", h_enter);
	reg_setup = reg_one(&kp_setup, "__arm64_sys_io_uring_setup", h_setup);
	if (pcreate && k_srb)
		pde = pcreate("iouring_track", 0644, NULL, &i_pops);
	pr_err("iouring_track: ready hooks enter=%d setup=%d proc=%d\n",
	       reg_enter, reg_setup, pde != NULL);
	return 0;
}

static void __exit ir_exit(void)
{
	if (reg_enter) unregister_kprobe(&kp_enter);
	if (reg_setup) unregister_kprobe(&kp_setup);
	if (pde && k_remove) k_remove(pde);
	pr_err("iouring_track: exit\n");
}

module_init(ir_init);
module_exit(ir_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-007 io_uring enter/setup counters via kprobe syscall wrappers (BACKPORT-7.4)");
MODULE_AUTHOR("h2");
