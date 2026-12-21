// lsm_track — F-008 (Landlock/LSM) observability for BACKPORT-7.4.
//
// 5.10 vendor has the classic LSM hooks but no Landlock. This module hooks
// the two hottest generic LSM entry points (security_file_open,
// security_inode_permission) and counts invocations with last args, giving
// the measured baseline for any future Landlock/LSM source port. Decisions
// are never altered: handlers only count and return 0.
//
// Control surface: read /proc/lsm_track; write "0" to reset counters.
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

static kallsyms_fn kln_fn;
static proc_remove_fn k_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *pde;

static atomic_long_t c_file_open = ATOMIC_LONG_INIT(0);
static atomic_long_t c_ino_perm = ATOMIC_LONG_INIT(0);
static atomic_long_t c_unresolved = ATOMIC_LONG_INIT(0);
static unsigned long last_file, last_inode, last_mask;
static int reg_file, reg_ino, reg_sf, reg_si;
static struct kprobe kp_file, kp_ino, kp_sf, kp_si;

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

static int h_file(struct kprobe *p, struct pt_regs *r)
{
	atomic_long_inc(&c_file_open);
	last_file = (unsigned long)r->regs[0];
	return 0;
}
static int h_ino(struct kprobe *p, struct pt_regs *r)
{
	atomic_long_inc(&c_ino_perm);
	last_inode = (unsigned long)r->regs[0];
	last_mask = (unsigned long)r->regs[1] & 0xffffffffUL;
	return 0;
}

static int reg_one(struct kprobe *kp, const char *sym, kprobe_pre_handler_t h)
{
	unsigned long a = kln(sym);
	if (!a) {
		pr_err("lsm_track: %s unresolved\n", sym);
		atomic_long_inc(&c_unresolved);
		return 0;
	}
	kp->addr = (kprobe_opcode_t *)a;
	kp->pre_handler = h;
	if (register_kprobe(kp)) {
		pr_err("lsm_track: %s register failed\n", sym);
		return 0;
	}
	return 1;
}

static ssize_t l_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	(void)f;
	mutex_lock(&kbuf_lock);
	kp = kbuf;
	put("lsm_track file_open="); putdec((long)atomic_long_read(&c_file_open));
	put(" inode_permission="); putdec((long)atomic_long_read(&c_ino_perm));
	put(" unresolved="); putdec((long)atomic_long_read(&c_unresolved));
	put("\nlast_file="); puthex(last_file);
	put(" last_inode="); puthex(last_inode);
	put(" last_mask="); putdec((long)last_mask);
	put("\nhooks file="); putdec(reg_file);
	put(" ino="); putdec(reg_ino);
	put(" selfile="); putdec(reg_sf);
	put(" selino="); putdec(reg_si);
	put("\nwrite 0=reset counters\n");
	if (!k_srb) { mutex_unlock(&kbuf_lock); return -EIO; }
	{
		long ret = k_srb(buf, len, off, kbuf, (size_t)(kp - kbuf));
		mutex_unlock(&kbuf_lock);
		return ret;
	}
}

static ssize_t l_write(struct file *f, const char __user *ubuf, size_t len, loff_t *pp)
{
	char tmp[8]; long n;
	(void)f;
	if (!k_swb) return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0) return (ssize_t)len;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	if (tmp[0] == '0') {
		atomic_long_set(&c_file_open, 0);
		atomic_long_set(&c_ino_perm, 0);
		last_file = last_inode = last_mask = 0;
	}
	return (ssize_t)len;
}

static const struct proc_ops l_pops = { .proc_read = l_read, .proc_write = l_write };

static int __init lsmt_init(void)
{
	proc_create_fn pcreate;
	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) { pr_err("lsm_track: no kallsyms_lookup_name\n"); return -ENOENT; }
	k_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");
	reg_file = reg_one(&kp_file, "security_file_open", h_file);
	reg_ino = reg_one(&kp_ino, "security_inode_permission", h_ino);
	/* Vendor LTO may inline the generic LSM dispatch into callers, leaving
	 * the out-of-line copies cold. Hook the SELinux implementations too so
	 * real decisions are counted on this kernel. */
	reg_sf = reg_one(&kp_sf, "selinux_file_open", h_file);
	reg_si = reg_one(&kp_si, "selinux_inode_permission", h_ino);
	if (pcreate && k_srb)
		pde = pcreate("lsm_track", 0644, NULL, &l_pops);
	pr_err("lsm_track: ready hooks file=%d ino=%d proc=%d\n",
	       reg_file, reg_ino, pde != NULL);
	return 0;
}

static void __exit lsmt_exit(void)
{
	if (reg_file) unregister_kprobe(&kp_file);
	if (reg_ino) unregister_kprobe(&kp_ino);
	if (reg_sf) unregister_kprobe(&kp_sf);
	if (reg_si) unregister_kprobe(&kp_si);
	if (pde && k_remove) k_remove(pde);
	pr_err("lsm_track: exit\n");
}

module_init(lsmt_init);
module_exit(lsmt_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-008 LSM hook counters via kprobes (BACKPORT-7.4 Landlock baseline)");
MODULE_AUTHOR("h2");
