// mglru_probe_core — BACKPORT-7.4 F-001 probe: Stage A observability + Stage B
// policy on the vendor 5.10.236 reclaim path. No text patching.
//
// Stage A (read-only) kprobes:
//   shrink_node, shrink_node_memcgs, get_scan_count (kretprobe entry count),
//   page_referenced, shrink_slab, do_try_to_free_pages, mark_page_accessed.
//
// Stage B policy, selected by writing one digit to /proc/mglru_probe:
//   1 anon-light      get_scan_count return: halve anon targets  nr[0], nr[1]
//   2 file-light      get_scan_count return: halve file targets  nr[2], nr[3]
//   3 aggressive      get_scan_count return: raise every non-zero target by
//                     50% (cap 256) — scan more of every list
//   4 generation-aware shrink_node entry: sample the 1024-entry generation
//                     table (tracked / young / ratio) and clamp priority down
//                     to the age tier: ratio >= 60% -> 2 (scan 1/4 of the
//                     LRU), ratio <= 30% -> 0 (full scan), else 1 (1/2).
//                     The clamp is downward only (old > tier): priority never
//                     rises, so both do_try_to_free_pages (--priority >= 0) and
//                     balance_pgdat (--priority >= 1) always terminate.
//   5 priority        shrink_node entry: scan_control.priority = 0
//
// nr[] layout (5.10 enum lru_list, evictable part): 0 INACTIVE_ANON,
// 1 ACTIVE_ANON, 2 INACTIVE_FILE, 3 ACTIVE_FILE. scan_control.priority is the
// s8 at offset 0x2b (verified by scprobe / docs/OFFSETS.md).
//
// Generation clock: mark_page_accessed fills a 1024-entry direct-mapped table
// {page, gen}; cur_gen advances every 256 accesses, so an entry is "young"
// when cur_gen - gen <= 1. Mode 4 samples the table (tracked / young / ratio).
// A kprobe + kretprobe on one symbol do not compose on this kernel, so
// get_scan_count is hooked by a single kretprobe whose entry handler counts
// the hit and whose return handler rewrites nr[].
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
#include <linux/spinlock.h>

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
	"shrink_node", "shrink_node_memcgs", "get_scan_count",
	"page_referenced", "shrink_slab", "do_try_to_free_pages",
};
#define NHOOKS (int)(sizeof(hook_names) / sizeof(hook_names[0]))
#define SC_PRIORITY_OFF 0x2b
#define GTAB 1024
#define GEN_ACCESSES 256

static atomic_long_t hits[NHOOKS];
static DEFINE_MUTEX(kbuf_lock);
static DEFINE_SPINLOCK(mg_lock);
static int registered[NHOOKS], reg_err[NHOOKS];
static struct kprobe kps[NHOOKS];
static struct kretprobe gkrp;
static struct proc_dir_entry *mpde;
static proc_remove_fn m_remove;
static srb_fn m_srb;
static swb_fn m_swb;

static int policy_mode;          /* 0 off, 1 anon-light, 2 file-light, 3 agg, 4 gen, 5 prio */
static atomic_long_t policy_changed, policy_hits, prio_gt0, prio_zero, accesses;
static atomic_long_t tier_cnt[3];
static unsigned long last_before[4], last_after[4];
static int last_snap_mode;
static unsigned long g_tracked, g_young, g_ratio;
static unsigned long gpage[GTAB];
static unsigned int ggen[GTAB];
static atomic_t cur_gen = ATOMIC_INIT(1);

static struct kprobe mkp = { .symbol_name = "mark_page_accessed" };
static int mk_reg;
static char mbuf[1024];
static char *mp = mbuf;
static char *mend = mbuf + sizeof(mbuf) - 1;

static void putc(char c) { if (mp < mend) *mp++ = c; *mp = 0; }
static void put(const char *s) { while (*s) putc(*s++); }
static void putdec(long v)
{
	unsigned long u = v < 0 ? (unsigned long)-v : (unsigned long)v;
	unsigned long d = 1;
	if (v < 0) putc('-');
	while (u / d >= 10) d *= 10;
	while (d) { putc((char)('0' + (u / d) % 10)); d /= 10; }
}

static int h0(struct kprobe *p, struct pt_regs *r)
{
	struct scan_control *sc = (struct scan_control *)(unsigned long)r->regs[1];
	s8 *prio;
	s8 old, tier;
	int m, i;
	unsigned long cur = (unsigned long)atomic_read(&cur_gen);
	unsigned long trk = 0, yng = 0, ratio, flags;

	(void)p;
	atomic_long_inc(&hits[0]);
	m = READ_ONCE(policy_mode);
	if (!sc || (m != 4 && m != 5))
		return 0;
	if (m == 4) {
		for (i = 0; i < GTAB; i++) {
			unsigned long gp = READ_ONCE(gpage[i]);
			unsigned int g;
			if (!gp)
				continue;
			trk++;
			g = READ_ONCE(ggen[i]);
			if (g && (cur - (unsigned long)g) <= 1)
				yng++;
		}
		if (!trk)
			return 0;	/* no samples yet: leave priority alone */
		if (trk > 1000000UL)
			trk = 1000000UL;
		ratio = yng * 100 / trk;
		spin_lock_irqsave(&mg_lock, flags);
		g_tracked = trk;
		g_young = yng;
		g_ratio = ratio;
		spin_unlock_irqrestore(&mg_lock, flags);
		/* Age tier: mostly young -> scan 1/4, mostly cold -> full scan.
		 * Downward clamp only (old > tier): a raise would pin kswapd's
		 * do/while (sc.priority--, while >= 1) or do_try_to_free_pages
		 * (--sc->priority >= 0) forever when nothing is reclaimable. */
		if (ratio >= 60)
			tier = 2;
		else if (ratio <= 30)
			tier = 0;
		else
			tier = 1;
	} else {
		tier = 0;
	}
	atomic_long_inc(&tier_cnt[(int)tier]);
	prio = (s8 *)((char *)sc + SC_PRIORITY_OFF);
	old = *prio;
	if (old > 0)
		atomic_long_inc(&prio_gt0);
	if (old > tier)
		*prio = tier;
	if (*prio == 0)
		atomic_long_inc(&prio_zero);
	if (*prio != old)
		atomic_long_inc(&policy_changed);
	atomic_long_inc(&policy_hits);
	return 0;
}

#define H(n) static int h##n(struct kprobe *p, struct pt_regs *r) \
	{ (void)p; (void)r; atomic_long_inc(&hits[n]); return 0; }
H(1) H(3) H(4) H(5)

static int g_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	atomic_long_inc(&hits[2]);
	*(unsigned long *)ri->data = (unsigned long)regs->regs[2]; /* nr[] */
	return 0;
}

static int g_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	unsigned long *nr = (unsigned long *)(*(unsigned long *)ri->data);
	unsigned long b[4], a[4], flags;
	int m = READ_ONCE(policy_mode), i, ch = 0;

	(void)regs;
	if (!nr)
		return 0;
	for (i = 0; i < 4; i++)
		b[i] = nr[i];
	if (m == 1) {
		nr[0] /= 2;
		nr[1] /= 2;
	} else if (m == 2) {
		nr[2] /= 2;
		nr[3] /= 2;
	} else if (m == 3) {
		for (i = 0; i < 4; i++) {
			unsigned long v = nr[i];
			if (!v)
				continue;
			v += v / 2;
			if (v > 256)
				v = 256;
			nr[i] = v;
		}
	}
	for (i = 0; i < 4; i++) {
		a[i] = nr[i];
		if (a[i] != b[i])
			ch = 1;
	}
	spin_lock_irqsave(&mg_lock, flags);
	for (i = 0; i < 4; i++) {
		last_before[i] = b[i];
		last_after[i] = a[i];
	}
	last_snap_mode = m;
	spin_unlock_irqrestore(&mg_lock, flags);
	if (m >= 1 && m <= 3) {
		atomic_long_inc(&policy_hits);
		if (ch)
			atomic_long_inc(&policy_changed);
	}
	return 0;
}

static int mk_handler(struct kprobe *p, struct pt_regs *r)
{
	unsigned long page = r->regs[0];
	unsigned long idx;
	unsigned int cur;

	(void)p;
	if (!page)
		return 0;
	idx = (page >> 12) & (GTAB - 1);
	cur = (unsigned int)atomic_read(&cur_gen);
	WRITE_ONCE(gpage[idx], page);
	WRITE_ONCE(ggen[idx], cur);
	if ((atomic_long_inc_return(&accesses) & (GEN_ACCESSES - 1)) == 0)
		atomic_inc(&cur_gen);
	return 0;
}

static ssize_t m_write(struct file *f, const char __user *ubuf, size_t len, loff_t *ppos)
{
	char tmp[8];
	int val = 0, i = 0;
	long n;

	(void)f;
	if (!m_swb)
		return -EIO;
	n = m_swb(tmp, sizeof(tmp) - 1, ppos, ubuf, len);
	if (n < 0)
		return n;
	if ((size_t)n < (size_t)len)
		return -EINVAL;
	tmp[n] = 0;
	while (i < n && (tmp[i] == ' ' || tmp[i] == '\t' || tmp[i] == '\n'))
		i++;
	if (i >= n || tmp[i] < '0' || tmp[i] > '9')
		return -EINVAL;
	while (i < n && tmp[i] >= '0' && tmp[i] <= '9') {
		val = val * 10 + (tmp[i] - '0');
		if (val > 5)
			return -EINVAL;
		i++;
	}
	while (i < n && (tmp[i] == ' ' || tmp[i] == '\t' || tmp[i] == '\n'))
		i++;
	if (i != n)
		return -EINVAL;
	WRITE_ONCE(policy_mode, val);
	return (ssize_t)len;
}

static ssize_t m_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	unsigned long bef[4], aft[4], trk, yng, ratio, flags;
	int i, sm;

	(void)f;
	mutex_lock(&kbuf_lock);
	spin_lock_irqsave(&mg_lock, flags);
	for (i = 0; i < 4; i++) { bef[i] = last_before[i]; aft[i] = last_after[i]; }
	trk = g_tracked; yng = g_young; ratio = g_ratio;
	sm = last_snap_mode;
	spin_unlock_irqrestore(&mg_lock, flags);
	mp = mbuf;
	put("mglru_probe stage B policy (write 0..5 to /proc/mglru_probe: "
	    "1 anon-light 2 file-light 3 aggressive 4 generation-aware 5 priority)\n");
	put("policy_mode="); putdec(READ_ONCE(policy_mode));
	put(" changed="); putdec(atomic_long_read(&policy_changed));
	put(" phits="); putdec(atomic_long_read(&policy_hits));
	put(" gt0="); putdec(atomic_long_read(&prio_gt0));
	put(" zero="); putdec(atomic_long_read(&prio_zero));
	put(" t0="); putdec(atomic_long_read(&tier_cnt[0]));
	put(" t1="); putdec(atomic_long_read(&tier_cnt[1]));
	put(" t2="); putdec(atomic_long_read(&tier_cnt[2]));
	put(" gen="); putdec(atomic_read(&cur_gen));
	put(" acc="); putdec(atomic_long_read(&accesses));
	put(" trk="); putdec((long)trk);
	put(" yng="); putdec((long)yng);
	put(" ratio="); putdec((long)ratio);
	put("\nbefore= "); putdec((long)bef[0]); put(","); putdec((long)bef[1]); put(",");
	putdec((long)bef[2]); put(","); putdec((long)bef[3]);
	put("\nafter=  "); putdec((long)aft[0]); put(","); putdec((long)aft[1]); put(",");
	putdec((long)aft[2]); put(","); putdec((long)aft[3]); put("\n");
	for (i = 0; i < NHOOKS; i++) {
		put(hook_names[i]); put(": reg="); putdec(registered[i]);
		put(" err="); putdec(reg_err[i]);
		put(" hits="); putdec(atomic_long_read(&hits[i])); put("\n");
	}
	put("\nsum mode="); putdec(READ_ONCE(policy_mode));
	put(" sm="); putdec(sm);
	put(" bef="); putdec((long)bef[0]); put(","); putdec((long)bef[1]); put(",");
	putdec((long)bef[2]); put(","); putdec((long)bef[3]);
	put(" aft="); putdec((long)aft[0]); put(","); putdec((long)aft[1]); put(",");
	putdec((long)aft[2]); put(","); putdec((long)aft[3]);
	put(" ch="); putdec(atomic_long_read(&policy_changed));
	put(" ph="); putdec(atomic_long_read(&policy_hits));
	put(" gt0="); putdec(atomic_long_read(&prio_gt0));
	put(" z="); putdec(atomic_long_read(&prio_zero));
	put(" t0="); putdec(atomic_long_read(&tier_cnt[0]));
	put(" t1="); putdec(atomic_long_read(&tier_cnt[1]));
	put(" t2="); putdec(atomic_long_read(&tier_cnt[2]));
	put(" gen="); putdec(atomic_read(&cur_gen));
	put(" acc="); putdec(atomic_long_read(&accesses));
	put(" trk="); putdec((long)trk);
	put(" yng="); putdec((long)yng);
	put(" ratio="); putdec((long)ratio);
	put(" gsc="); putdec(atomic_long_read(&hits[2]));
	put(" sn="); putdec(atomic_long_read(&hits[0]));
	put("\n");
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
		if (i == 2)
			continue;	/* get_scan_count: kretprobe below */
		kps[i].symbol_name = hook_names[i];
		kps[i].pre_handler = i == 0 ? h0 : i == 1 ? h1 : i == 3 ? h3 : i == 4 ? h4 : h5;
		reg_err[i] = register_kprobe(&kps[i]);
		registered[i] = reg_err[i] == 0;
		if (reg_err[i])
			pr_err("mglru_probe: %s register failed %d\n", hook_names[i], reg_err[i]);
	}
	memset(&gkrp, 0, sizeof(gkrp));
	gkrp.kp.symbol_name = hook_names[2];
	gkrp.entry_handler = g_entry;
	gkrp.handler = g_ret;
	gkrp.data_size = sizeof(unsigned long);
	gkrp.maxactive = 64;
	reg_err[2] = register_kretprobe(&gkrp);
	registered[2] = reg_err[2] == 0;
	if (reg_err[2])
		pr_err("mglru_probe: get_scan_count kretprobe failed %d\n", reg_err[2]);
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
		if (i != 2 && registered[i])
			unregister_kprobe(&kps[i]);
	if (registered[2])
		unregister_kretprobe(&gkrp);
	if (mk_reg)
		unregister_kprobe(&mkp);
	if (mpde && m_remove)
		m_remove(mpde);
	pr_err("mglru_probe: exit\n");
}

module_init(m_init);
module_exit(m_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-001 MGLRU probe: Stage A reclaim-path kprobes + Stage B policy (modes 1-5)");
MODULE_AUTHOR("h2");
