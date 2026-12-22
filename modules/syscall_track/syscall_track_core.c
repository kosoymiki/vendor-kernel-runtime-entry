// syscall_track — F-011 (31 new syscalls) presence + call counters.
//
// 7.4 adds 31 syscalls (cachestat, epoll_pwait2, futex_waitv, mseal,
// landlock_*, map_shadow_stack, set_mempolicy_home_node, ...). 5.10 vendor
// has none of them. This module resolves each 7.4 wrapper symbol through
// kallsyms, hooks the ones that exist (none on 5.10 today), and reports
// present/absent plus per-syscall hit counters — the exact inventory a
// syscall-table backport (table patch + CFI-safe trampolines) starts from.
// Absence is reported, never faked: unresolved symbols are counted and
// shown as absent=1, and no syscall behavior is changed.
//
// Control surface: read /proc/syscall_track; write "0" to reset counters.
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

#define NSW 31
static kallsyms_fn kln_fn;
static proc_remove_fn k_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *pde;

/* The complete 7.4 syscall delta vs the vendor 5.10 asm-generic/unistd.h
 * (31 new __NR_* entries): arm64 wraps each as __arm64_sys_<name>. */
static const char * const sys_names[NSW] = {
	"__arm64_sys_cachestat",
	"__arm64_sys_epoll_pwait2",
	"__arm64_sys_fchmodat2",
	"__arm64_sys_fchroot",
	"__arm64_sys_file_getattr",
	"__arm64_sys_file_setattr",
	"__arm64_sys_futex_requeue",
	"__arm64_sys_futex_wait",
	"__arm64_sys_futex_waitv",
	"__arm64_sys_futex_wake",
	"__arm64_sys_getxattrat",
	"__arm64_sys_landlock_add_rule",
	"__arm64_sys_landlock_create_ruleset",
	"__arm64_sys_landlock_restrict_self",
	"__arm64_sys_listmount",
	"__arm64_sys_listns",
	"__arm64_sys_listxattrat",
	"__arm64_sys_lsm_get_self_attr",
	"__arm64_sys_lsm_list_modules",
	"__arm64_sys_lsm_set_self_attr",
	"__arm64_sys_map_shadow_stack",
	"__arm64_sys_memfd_secret",
	"__arm64_sys_mount_setattr",
	"__arm64_sys_mseal",
	"__arm64_sys_open_tree_attr",
	"__arm64_sys_quotactl_fd",
	"__arm64_sys_removexattrat",
	"__arm64_sys_rseq_slice_yield",
	"__arm64_sys_set_mempolicy_home_node",
	"__arm64_sys_setxattrat",
	"__arm64_sys_statmount",
};
static atomic_long_t sys_hits[NSW];
static unsigned long sys_addr[NSW];
static int regflag[NSW];
static struct kprobe kps[NSW];
static atomic_long_t c_unresolved = ATOMIC_LONG_INIT(0);

static char kbuf[3072];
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

static int h_generic(struct kprobe *p, struct pt_regs *r)
{
	int i;
	for (i = 0; i < NSW; i++) {
		if (&kps[i] == p) {
			atomic_long_inc(&sys_hits[i]);
			break;
		}
	}
	return 0;
}

static ssize_t sc_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	int i;
	(void)f;
	mutex_lock(&kbuf_lock);
	kp = kbuf;
	put("syscall_track unresolved=");
	putdec((long)atomic_long_read(&c_unresolved));
	put("\n");
	for (i = 0; i < NSW; i++) {
		put(sys_names[i]);
		put(" present=");
		putdec(sys_addr[i] ? 1 : 0);
		put(" addr=");
		puthex(sys_addr[i]);
		put(" hits=");
		putdec((long)atomic_long_read(&sys_hits[i]));
		put(" reg=");
		putdec(regflag[i]);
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

static ssize_t sc_write(struct file *f, const char __user *ubuf, size_t len, loff_t *pp)
{
	char tmp[8]; long n; int i;
	(void)f;
	if (!k_swb) return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0) return n;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	if (tmp[0] == '0') {
		for (i = 0; i < NSW; i++) atomic_long_set(&sys_hits[i], 0);
	}
	return (ssize_t)len;
}

static const struct proc_ops sc_pops = { .proc_read = sc_read, .proc_write = sc_write };

static int __init sct_init(void)
{
	proc_create_fn pcreate;
	int i, nreg = 0;
	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) { pr_err("syscall_track: no kallsyms_lookup_name\n"); return -ENOENT; }
	k_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");
	for (i = 0; i < NSW; i++) {
		atomic_long_set(&sys_hits[i], 0);
		sys_addr[i] = kln(sys_names[i]);
		if (!sys_addr[i]) {
			pr_err("syscall_track: %s absent in this kernel\n", sys_names[i]);
			atomic_long_inc(&c_unresolved);
			continue;
		}
		kps[i].addr = (kprobe_opcode_t *)sys_addr[i];
		kps[i].pre_handler = h_generic;
		if (register_kprobe(&kps[i])) {
			pr_err("syscall_track: %s register failed\n", sys_names[i]);
			continue;
		}
		regflag[i] = 1;
		nreg++;
	}
	if (pcreate && k_srb)
		pde = pcreate("syscall_track", 0644, NULL, &sc_pops);
	pr_err("syscall_track: ready hooked=%d/%d proc=%d\n", nreg, NSW, pde != NULL);
	return 0;
}

static void __exit sct_exit(void)
{
	int i;
	for (i = 0; i < NSW; i++)
		if (regflag[i]) unregister_kprobe(&kps[i]);
	if (pde && k_remove) k_remove(pde);
	pr_err("syscall_track: exit\n");
}

module_init(sct_init);
module_exit(sct_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-011 7.4 syscall presence/count inventory via kprobe wrappers (BACKPORT-7.4)");
MODULE_AUTHOR("h2");
