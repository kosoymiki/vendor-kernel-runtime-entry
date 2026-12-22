// memcg_track — F-005 (memcontrol-v1) observability for BACKPORT-7.4.
//
// 5.10 has the memcontrol.c charge path but no 7.4 memcontrol-v1 split.
// This module hooks the real charge entry points (__mem_cgroup_charge,
// __mem_cgroup_try_charge_swap, and mem_cgroup_uncharge when present) and
// keeps exact counters plus last page/mm pointers. It changes no charging
// behavior; it is the measured baseline a source port would replace.
//
// Control surface: read /proc/memcg_track; write "0" to reset counters.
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

#define NHOOKS 4
static kallsyms_fn kln_fn;
static proc_remove_fn k_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *pde;

/* Vendor 5.10: mem_cgroup_uncharge is not an out-of-line symbol; the real
 * uncharge entry points present in kallsyms are __mem_cgroup_uncharge and
 * obj_cgroup_uncharge. */
static const char *hook_names[NHOOKS] = {
	"__mem_cgroup_charge", "__mem_cgroup_try_charge_swap",
	"__mem_cgroup_uncharge", "obj_cgroup_uncharge"
};
static atomic_long_t hook_hits[NHOOKS];
static atomic_long_t c_unresolved = ATOMIC_LONG_INIT(0);
static unsigned long last_page, last_mm, last_entry;
static struct kprobe kps[NHOOKS];
static int regflag[NHOOKS];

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

static int h_generic(struct kprobe *p, struct pt_regs *r);

static int h_generic(struct kprobe *p, struct pt_regs *r)
{
	int i;
	for (i = 0; i < NHOOKS; i++) {
		if (&kps[i] == p) {
			atomic_long_inc(&hook_hits[i]);
			last_page = (unsigned long)r->regs[0];
			last_mm = (unsigned long)r->regs[1];
			last_entry = (unsigned long)r->regs[1];
			break;
		}
	}
	return 0;
}

static int reg_one(int i)
{
	unsigned long a = kln(hook_names[i]);
	if (!a) {
		pr_err("memcg_track: %s unresolved\n", hook_names[i]);
		atomic_long_inc(&c_unresolved);
		return 0;
	}
	kps[i].addr = (kprobe_opcode_t *)a;
	kps[i].pre_handler = h_generic;
	if (register_kprobe(&kps[i])) {
		pr_err("memcg_track: %s register failed\n", hook_names[i]);
		return 0;
	}
	regflag[i] = 1;
	return 1;
}

static ssize_t m_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	int i;
	(void)f;
	mutex_lock(&kbuf_lock);
	kp = kbuf;
	put("memcg_track unresolved="); putdec((long)atomic_long_read(&c_unresolved));
	put("\nlast_page="); puthex(last_page);
	put(" last_mm="); puthex(last_mm);
	for (i = 0; i < NHOOKS; i++) {
		put("\n");
		put(hook_names[i]);
		put(" addr=");
		puthex(regflag[i] ? (unsigned long)kps[i].addr : 0UL);
		put(" hits=");
		putdec((long)atomic_long_read(&hook_hits[i]));
		put(" reg=");
		putdec(regflag[i]);
	}
	put("\nwrite 0=reset counters\n");
	if (!k_srb) { mutex_unlock(&kbuf_lock); return -EIO; }
	{
		long ret = k_srb(buf, len, off, kbuf, (size_t)(kp - kbuf));
		mutex_unlock(&kbuf_lock);
		return ret;
	}
}

static ssize_t m_write(struct file *f, const char __user *ubuf, size_t len, loff_t *pp)
{
	char tmp[8]; long n; int i;
	(void)f;
	if (!k_swb) return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0) return n;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	if (tmp[0] == '0') {
		for (i = 0; i < NHOOKS; i++) atomic_long_set(&hook_hits[i], 0);
		last_page = last_mm = last_entry = 0;
	}
	return (ssize_t)len;
}

static const struct proc_ops m_pops = { .proc_read = m_read, .proc_write = m_write };

static int __init mt_init(void)
{
	proc_create_fn pcreate;
	int i, nreg = 0;
	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) { pr_err("memcg_track: no kallsyms_lookup_name\n"); return -ENOENT; }
	k_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");
	for (i = 0; i < NHOOKS; i++) {
		atomic_long_set(&hook_hits[i], 0);
		nreg += reg_one(i);
	}
	if (pcreate && k_srb)
		pde = pcreate("memcg_track", 0644, NULL, &m_pops);
	pr_err("memcg_track: ready hooks=%d/%d proc=%d\n", nreg, NHOOKS, pde != NULL);
	return 0;
}

static void __exit mt_exit(void)
{
	int i;
	for (i = 0; i < NHOOKS; i++)
		if (regflag[i]) unregister_kprobe(&kps[i]);
	if (pde && k_remove) k_remove(pde);
	pr_err("memcg_track: exit\n");
}

module_init(mt_init);
module_exit(mt_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-005 memcontrol-v1 charge-path counters via kprobes (BACKPORT-7.4)");
MODULE_AUTHOR("h2");
