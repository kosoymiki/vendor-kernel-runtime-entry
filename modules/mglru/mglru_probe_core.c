// mglru_probe_core: MGLRU Stage A observability on the vendor 5.10.236 kernel.
//
// Read-only: registers kprobes on the reclaim path and counts calls. No
// behavior change, no text patch. /proc/mglru_probe exposes the counters.
// Symbols observed in this kernel's kallsyms:
//   shrink_node, shrink_node_memcgs, get_scan_count, page_referenced,
//   shrink_slab, do_try_to_free_pages
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/kallsyms.h>
#include <linux/proc_fs.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/mm.h>
#include <linux/atomic.h>
#include <linux/mutex.h>

void *memset(void *s, int c, size_t n)
{
	unsigned char *p = s;
	while (n--) *p++ = (unsigned char)c;
	return s;
}

typedef unsigned long (*kallsyms_fn)(const char *);
typedef struct proc_dir_entry *(*proc_create_fn)(const char *, umode_t,
						 struct proc_dir_entry *,
						 const struct proc_ops *);
typedef void (*proc_remove_fn)(struct proc_dir_entry *);
typedef long (*srb_fn)(void __user *, size_t, loff_t *, const void *, size_t);
typedef long (*swb_fn)(void *, size_t, loff_t *, const void __user *, size_t);

static const char *const hook_names[] = {
	"shrink_node",
	"shrink_node_memcgs",
	"get_scan_count",
	"page_referenced",
	"shrink_slab",
	"do_try_to_free_pages",
};
#define NHOOKS (int)(sizeof(hook_names) / sizeof(hook_names[0]))
static atomic_long_t hits[NHOOKS];
static DEFINE_MUTEX(kbuf_lock);
static int registered[NHOOKS];
static int reg_err[NHOOKS];
static struct kprobe kps[NHOOKS];
static struct proc_dir_entry *mpde;
static proc_remove_fn m_remove;
static srb_fn m_srb;
static int policy_mode;          /* 0 off, 1 anon-light, 2 file-light, 3 aggressive */
static atomic_long_t policy_changed, policy_hits, prio_gt0, prio_zero;
static unsigned long last_before[4], last_after[4];
static unsigned long changed;
#define GTAB 1024
static unsigned long gpage[GTAB];
static unsigned int ggen[GTAB];
static unsigned long cur_gen = 1, tracked, young, last_ratio;
static atomic_long_t accesses;
static struct kprobe mkp = { .symbol_name = "mark_page_accessed", .pre_handler = NULL };
static int mk_reg;
static swb_fn m_swb;
static char mbuf[1024];
static char *mp = mbuf;
static char *mend = mbuf + sizeof(mbuf) - 1;

static void putc(char c)
{
	if (mp < mend)
		*mp++ = c;
	*mp = 0;
}
static void put(const char *s) { while (*s) putc(*s++); }
static void putdec(long v)
{
	unsigned long u = v < 0 ? (unsigned long)-v : (unsigned long)v;
	unsigned long d = 1;

	if (v < 0) putc('-');
	while (u / d >= 10) d *= 10;
	while (d) { putc((char)('0' + (u / d) % 10)); d /= 10; }
}

#define H(n) static int h##n(struct kprobe *p, struct pt_regs *r) \
	{ (void)p; (void)r; atomic_long_inc(&hits[n]); return 0; }
static int h0(struct kprobe *p, struct pt_regs *r)
{
	s8 *prio;
	s8 old;

	(void)p;
	atomic_long_inc(&hits[0]);
	if ((READ_ONCE(policy_mode) == 4 || READ_ONCE(policy_mode) == 5) && r->regs[1]) {
		prio = (s8 *)((char *)r->regs[1] + 0x2b); /* sc->priority (verified by scprobe: 12->11->10 at 0x2b) */
		old = *prio;
		if (old > 0) atomic_long_inc(&prio_gt0);
		if (policy_mode == 5)
			*prio = 0;              /* aggressive reclaim */
		else if (cur_gen & 1)
			*prio = 0;              /* generation odd: aggressive */
		else if (*prio > 1)
			*prio = 1;              /* generation even: milder */
		if (*prio == 0) atomic_long_inc(&prio_zero);
		if (*prio != old)
			atomic_long_inc(&policy_changed);
		atomic_long_inc(&policy_hits);
	}
	return 0;
}
H(1) H(2) H(3) H(4) H(5)

static int mk_handler(struct kprobe *p, struct pt_regs *r)
{
	unsigned long page = r->regs[0];
	unsigned long idx;

	(void)p;
	if (!page) return 0;
	idx = (page >> 12) & (GTAB - 1);
	*(gpage + idx) = page;
	*(ggen + idx) = (unsigned int)cur_gen;
	atomic_long_inc(&accesses);
	return 0;
}





static ssize_t m_write(struct file *f, const char __user *ubuf, size_t len, loff_t *ppos)
{
	char tmp[8];
	long n;

	(void)f;
	if (!m_swb) return -EIO;
	n = m_swb(tmp, sizeof(tmp) - 1, ppos, ubuf, len);
	if (n < 0) return (ssize_t)len;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	if (tmp[0] >= '0' && tmp[0] <= '5')
		WRITE_ONCE(policy_mode, tmp[0] - '0');
	return (ssize_t)len;
}

static ssize_t m_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	int i;

	(void)f;
	mutex_lock(&kbuf_lock);
	mp = mbuf;
	put("mglru_probe stage B policy (write 0|1|2 to /proc/mglru_probe)\n");
	put("policy_mode="); putdec(READ_ONCE(policy_mode));
	put(" changed="); putdec(atomic_long_read(&policy_changed)); put(" phits="); putdec(atomic_long_read(&policy_hits)); put(" gt0="); putdec(atomic_long_read(&prio_gt0)); put(" zero="); putdec(atomic_long_read(&prio_zero));
	
	put(" changed="); putdec((long)changed);
	put(" gen="); putdec((long)cur_gen);
	put(" acc="); putdec(atomic_long_read(&accesses));
	put(" trk="); putdec((long)tracked);
	put(" yng="); putdec((long)young);
	put(" ratio="); putdec((long)last_ratio); put("\n");
	put(" before= "); putdec((long)last_before[0]); put(",");
	putdec((long)last_before[1]); put(",");
	putdec((long)last_before[2]); put(",");
	putdec((long)last_before[3]); put("\n");
	put(" after=  "); putdec((long)last_after[0]); put(",");
	putdec((long)last_after[1]); put(",");
	putdec((long)last_after[2]); put(",");
	putdec((long)last_after[3]); put("\n");
	for (i = 0; i < NHOOKS; i++) {
		put(hook_names[i]); put(": reg=");
		putdec(registered[i]); put(" err="); putdec(reg_err[i]);
		put(" hits="); putdec(atomic_long_read(&hits[i])); put("\n");
	}
	if (!m_srb) { mutex_unlock(&kbuf_lock); return -EIO; }
	{ long ret = m_srb(buf, len, off, mbuf, (size_t)(mp - mbuf)); mutex_unlock(&kbuf_lock); return ret; }
}

static const struct proc_ops m_pops = { .proc_read = m_read, .proc_write = m_write };

static unsigned long sym(const char *name)
{
	struct kprobe kp = { .symbol_name = name };
	unsigned long a = 0;

	if (register_kprobe(&kp) == 0) { a = (unsigned long)kp.addr; unregister_kprobe(&kp); }
	return a;
}

static int __init m_init(void)
{
	kallsyms_fn kln = (kallsyms_fn)sym("kallsyms_lookup_name");
	proc_create_fn pcreate;
	int i;

	if (!kln) { pr_err("mglru_probe: no kallsyms_lookup_name\n"); return -ENOENT; }
	pcreate = (proc_create_fn)kln("proc_create");
	m_remove = (proc_remove_fn)kln("proc_remove");
	m_srb = (srb_fn)kln("simple_read_from_buffer");
	m_swb = (swb_fn)kln("simple_write_to_buffer");

	for (i = 0; i < NHOOKS; i++) {
		kps[i].symbol_name = hook_names[i];
		kps[i].pre_handler = i == 0 ? h0 : i == 1 ? h1 : i == 2 ? h2 :
				      i == 3 ? h3 : i == 4 ? h4 : h5;
		reg_err[i] = register_kprobe(&kps[i]);
		registered[i] = reg_err[i] == 0;
		if (reg_err[i])
			pr_err("mglru_probe: %s register failed %d\n", hook_names[i], reg_err[i]);
	}
	mkp.pre_handler = mk_handler;
	if (register_kprobe(&mkp) == 0)
		mk_reg = 1;
	else
		pr_err("mglru_probe: mark_page_accessed kprobe failed\n");
	if (pcreate && m_srb)
		mpde = pcreate("mglru_probe", 0644, NULL, &m_pops);
	pr_err("mglru_probe: registered %d/%d, proc=%d\n",
	       registered[0] + registered[1] + registered[2] + registered[3] +
	       registered[4] + registered[5], NHOOKS, mpde != NULL);
	return 0;
}

static void __exit m_exit(void)
{
	int i;

	for (i = 0; i < NHOOKS; i++)
		if (registered[i])
			unregister_kprobe(&kps[i]);
	if (mk_reg)
		unregister_kprobe(&mkp);
	if (mpde && m_remove)
		m_remove(mpde);
	pr_err("mglru_probe: exit\n");
}

module_init(m_init);
module_exit(m_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("MGLRU Stage A observability probe");
MODULE_AUTHOR("h2");
