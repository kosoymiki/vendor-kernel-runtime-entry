// alloc_tag — F-004: runtime port of the 7.4 allocation-tagging semantics
// (mm/alloc_tag.c + include/linux/alloc_tag.h) as a loadable module.
//
// Upstream shape: one ELF-section `struct alloc_tag` per allocation
// callsite, per-cpu `struct alloc_tag_counters {bytes, calls}`;
// alloc_tag_add(ref, tag, bytes) on a successful allocation (calls++ on
// each new ref, bytes += size), alloc_tag_sub(ref, bytes) on free via the
// stored reference (bytes -= size, calls--); readback sums the per-cpu
// counters (alloc_tag_read) and ranks tags by bytes (top users).
//
// The module owns the same data with its own storage (the tcp_md5
// template: upstream storage technique is not the essence):
//   - tag = callsite return address (regs[30] at the allocation entry),
//     registered in a hash table on first sight (the codetag registry);
//   - counters = per-cpu {bytes, calls} per tag, summed on readback
//     exactly like alloc_tag_read();
//   - reference = module-owned page->tag table (page_ext analogue):
//     head page -> tag index on allocation success, looked up and
//     cleared on free, so frees are charged to the allocating callsite
//     regardless of who frees;
//   - entries = kretprobe __alloc_pages_nodemask (add only on non-NULL
//     return — failed allocations never count) and kprobe __free_pages
//     (sub by the stored reference, mirroring alloc_tag_sub).
//
// Accounting honesty: compound allocations are stored once at the head
// page with the full order size, mirroring the single upstream page_ext
// reference. Pages allocated before the module loaded or through paths
// that bypass __alloc_pages_nodemask/__free_pages simply have no
// reference: frees of unrecorded pages are counted in c_unref (visible,
// never silently misattributed). If the page table is full, the bytes
// are still charged to the tag counters (alloc_tag_add does not consult
// page_ext feasibility either) but no reference is stored and c_full is
// incremented.
//
// Control surface: /proc/alloc_tag readback (globals, per-cpu summed
// total, top tags by live bytes, unresolved/full/unref counters, hook
// registration). Write "0" resets registry and counters.
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/atomic.h>
#include <linux/percpu.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/err.h>
#include <linux/string.h>

typedef unsigned long (*kallsyms_fn)(const char *);
typedef struct proc_dir_entry *(*proc_create_fn)(const char *, umode_t,
	struct proc_dir_entry *, const struct proc_ops *);
typedef void (*proc_remove_fn)(struct proc_dir_entry *);
typedef long (*srb_fn)(void __user *, size_t, loff_t *, const void *, size_t);
typedef long (*swb_fn)(void *, size_t, loff_t *, const void __user *, size_t);

#define AT_TAGS      256
#define AT_TAG_MASK  (AT_TAGS - 1)
#define AT_PAGES     262144
#define AT_PAGE_MASK (AT_PAGES - 1)

struct at_tag {
	unsigned long lr;
	int used;
};

struct at_counters {
	s64 bytes;
	long calls;
};

struct at_pageref {
	unsigned long page;
	unsigned int order;
	int tag;
};

static kallsyms_fn kln_fn;
static proc_remove_fn k_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *pde;

static struct at_tag *at_tags;
static struct at_counters *at_cpus;
static int at_ncpu;
static struct at_pageref *at_pages;

static atomic_long_t c_alloc = ATOMIC_LONG_INIT(0);
static atomic_long_t c_free = ATOMIC_LONG_INIT(0);
static atomic_long_t c_unresolved = ATOMIC_LONG_INIT(0);
static atomic_long_t c_full = ATOMIC_LONG_INIT(0);
static atomic_long_t c_unref = ATOMIC_LONG_INIT(0);
static atomic_long_t c_tags = ATOMIC_LONG_INIT(0);
static atomic_long_t ord_cnt[11];
static unsigned long last_lr, last_order;
static int reg_alloc, reg_free, reg_freeok, reg_unref, reg_commit;
static struct kretprobe krp_alloc;
static struct kprobe kp_free, kp_freeok, kp_unref, kp_commit;

static char kbuf[2048];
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

/* Tag registry: open addressing on the callsite LR. Registration happens
 * only from the kretprobe return path (plain integer ops, no allocation);
 * the table is preallocated at init and bounded — a full table reports
 * c_full and the bytes go to a shared fallback tag (index AT_TAGS-1 is
 * reserved for it and never registered by LR). */
#define AT_FALLBACK (AT_TAGS - 1)

static int at_tag_of(unsigned long lr)
{
	unsigned int i, idx = (unsigned int)((lr >> 4) ^ (lr >> 12)) & AT_TAG_MASK;

	for (i = 0; i < AT_TAGS - 1; i++) {
		unsigned int j = (idx + i) & AT_TAG_MASK;
		struct at_tag *t;

		if (j == AT_FALLBACK)
			continue;
		t = &at_tags[j];
		if (!t->used) {
			t->used = 1;
			t->lr = lr;
			atomic_long_inc(&c_tags);
			return (int)j;
		}
		if (t->lr == lr)
			return (int)j;
	}
	atomic_long_inc(&c_full);
	return AT_FALLBACK;
}

/* Page-reference hash (own implementation; 5.10 has no suitable
 * shipped helper for this table). Sequential PFNs must scatter:
 * a plain xor-fold keeps neighbours adjacent and linear probing
 * clusters into probe misses at free time. splitmix64 finalizer
 * on the PFN spreads consecutive pages uniformly. */
static unsigned int at_page_idx(unsigned long page)
{
	unsigned long x = page >> PAGE_SHIFT;

	x ^= x >> 30;
	x *= 0xbf58476d1ce4e5b9UL;
	x ^= x >> 27;
	x *= 0x94d049bb133111ebUL;
	x ^= x >> 31;
	return (unsigned int)x & AT_PAGE_MASK;
}

/* Linear-probing slot search for the exact head page. Returns the slot
 * index or AT_PAGES when absent (empty slot reached). */
static unsigned int at_page_find(unsigned long page)
{
	unsigned int i, idx = at_page_idx(page);

	for (i = 0; i < AT_PAGES; i++) {
		unsigned int j = (idx + i) & AT_PAGE_MASK;

		if (!at_pages[j].page)
			return AT_PAGES;
		if (at_pages[j].page == page)
			return j;
	}
	return AT_PAGES;
}

static unsigned int at_page_insert_slot(unsigned long page)
{
	unsigned int i, idx = at_page_idx(page);

	for (i = 0; i < AT_PAGES; i++) {
		unsigned int j = (idx + i) & AT_PAGE_MASK;

		if (!at_pages[j].page || at_pages[j].page == page)
			return j;
	}
	return AT_PAGES;
}

struct at_pending {
	unsigned long lr;
	unsigned int order;
	struct mm_struct *mm;
};

static int at_alloc_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct at_pending *pd = (struct at_pending *)ri->data;

	pd->lr = (unsigned long)regs->regs[30];
	pd->order = (unsigned int)regs->regs[1];
	pd->mm = current->mm;
	(void)pd->mm;
	return 0;
}

static int at_alloc_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct at_pending *pd = (struct at_pending *)ri->data;
	struct page *page = (struct page *)(unsigned long)regs->regs[0];
	struct at_counters *cnt;
	int tag;
	unsigned int order = pd->order;
	size_t bytes;
	unsigned int idx;

	if (!page || IS_ERR(page))
		return 0;
	if (order > 10)
		order = 10;
	bytes = (size_t)PAGE_SIZE << order;
	tag = at_tag_of(pd->lr);
	cnt = &at_cpus[smp_processor_id() * AT_TAGS + tag];
	cnt->bytes += (s64)bytes;
	cnt->calls += 1;
	atomic_long_inc(&c_alloc);
	atomic_long_inc(&ord_cnt[order]);
	last_lr = pd->lr;
	last_order = pd->order;
	/* store the reference: page_ext analogue (linear probing) */
	idx = at_page_insert_slot((unsigned long)page);
	if (idx >= AT_PAGES) {
		atomic_long_inc(&c_full);
		return 0;
	}
	at_pages[idx].page = (unsigned long)page;
	at_pages[idx].order = order;
	at_pages[idx].tag = tag;
	return 0;
}

static void at_sub(struct page *page, unsigned int order)
{
	struct at_counters *cnt;
	unsigned int stored_order;
	unsigned int idx;
	size_t bytes;
	int tag;

	if (!page)
		return;
	if (order > 10)
		order = 10;
	bytes = (size_t)PAGE_SIZE << order;
	idx = at_page_find((unsigned long)page);
	if (idx >= AT_PAGES) {
		/* Exact head miss: the free may carry a tail/subpage of
		 * a compound allocation. Find any stored record whose
		 * [page, page+2^stored_order) range covers this page. */
		unsigned int i, base = at_page_idx((unsigned long)page);

		for (i = 0; i < AT_PAGES; i++) {
			unsigned int j = (base + i) & AT_PAGE_MASK;
			unsigned long hp = at_pages[j].page;
			unsigned int ho;

			if (!hp)
				break;
			ho = at_pages[j].order;
			if (ho > 10)
				continue;
			if ((unsigned long)page >= hp &&
			    (unsigned long)page < hp + ((unsigned long)PAGE_SIZE << ho)) {
				idx = j;
				break;
			}
		}
	}
	if (idx >= AT_PAGES || at_pages[idx].tag < 0) {
		/* free of a page with no recorded reference (allocated
		 * before load or via a bypass path) */
		atomic_long_inc(&c_unref);
		return;
	}
	tag = at_pages[idx].tag;
	stored_order = at_pages[idx].order;
	if (stored_order > 10)
		stored_order = order;
	bytes = (size_t)PAGE_SIZE << stored_order;
	at_pages[idx].page = 0;
	at_pages[idx].order = 0;
	at_pages[idx].tag = -1;
	cnt = &at_cpus[smp_processor_id() * AT_TAGS + tag];
	cnt->bytes -= (s64)bytes;
	cnt->calls -= 1;
	atomic_long_inc(&c_free);
}

static int at_free(struct kprobe *p, struct pt_regs *r)
{
	(void)p;
	at_sub((struct page *)(unsigned long)r->regs[0],
	       (unsigned int)r->regs[1]);
	return 0;
}

static int at_freeok(struct kprobe *p, struct pt_regs *r)
{
	(void)p;
	at_sub((struct page *)(unsigned long)r->regs[0],
	       (unsigned int)r->regs[1]);
	return 0;
}

/* order-0 pcp path: free_unref_page(page) / free_unref_page_commit(page, pfn) */
static int at_unref(struct kprobe *p, struct pt_regs *r)
{
	(void)p;
	at_sub((struct page *)(unsigned long)r->regs[0], 0);
	return 0;
}

static int at_commit(struct kprobe *p, struct pt_regs *r)
{
	(void)p;
	at_sub((struct page *)(unsigned long)r->regs[0], 0);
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

static long at_sum_bytes(int tag)
{
	s64 v = 0;
	int cpu;

	for (cpu = 0; cpu < at_ncpu; cpu++)
		v += at_cpus[cpu * AT_TAGS + tag].bytes;
	return (long)v;
}

static long at_sum_calls(int tag)
{
	long v = 0;
	int cpu;

	for (cpu = 0; cpu < at_ncpu; cpu++)
		v += at_cpus[cpu * AT_TAGS + tag].calls;
	return v;
}

static ssize_t a_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	int i, shown = 0;
	long tot_b = 0, tot_c = 0;
	(void)f;
	mutex_lock(&kbuf_lock);
	kp = kbuf;
	put("alloc_tag allocs="); putdec((long)atomic_long_read(&c_alloc));
	put(" frees="); putdec((long)atomic_long_read(&c_free));
	put(" unresolved="); putdec((long)atomic_long_read(&c_unresolved));
	put(" full="); putdec((long)atomic_long_read(&c_full));
	put(" unref="); putdec((long)atomic_long_read(&c_unref));
	put(" tags="); putdec((long)atomic_long_read(&c_tags));
	put("\nlast_lr="); puthex(last_lr);
	put(" last_order="); putdec((long)last_order);
	put("\ntotal_live_bytes=");
	for (i = 0; i < AT_TAGS; i++) {
		tot_b += at_sum_bytes(i);
		tot_c += at_sum_calls(i);
	}
	putdec(tot_b);
	put(" total_live_calls="); putdec(tot_c);
	put("\ntop tags by live_bytes:\n");
	/* top-8 by live bytes: repeated max scan over the bounded table */
	{
		long used[8] = {0};
		int r, t;
		for (r = 0; r < 8; r++) {
			long bestv = 0;
			int best = -1;
			for (t = 0; t < AT_TAGS; t++) {
				int u, dup = 0;
				for (u = 0; u < r; u++)
					if (used[u] == t)
						dup = 1;
				if (dup)
					continue;
				if (at_tags[t].used || t == AT_FALLBACK) {
					long v = at_sum_bytes(t);
					if (v > bestv) {
						bestv = v;
						best = t;
					}
				}
			}
			if (best < 0)
				break;
			used[r] = best;
			put(" tag="); putdec(best);
			put(" lr="); puthex(at_tags[best].lr);
			put(" live_bytes="); putdec(bestv);
			put(" live_calls="); putdec(at_sum_calls(best));
			put("\n");
			shown++;
		}
		(void)shown;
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
	put("hooks alloc=");
	putdec(reg_alloc);
	put(" free=");
	putdec(reg_free);
	put(" freeok=");
	putdec(reg_freeok);
	put(" unref=");
	putdec(reg_unref);
	put(" commit=");
	putdec(reg_commit);
	put("\nwrite 0=reset counters\n");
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
	if (n < 0) return n;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	if (tmp[0] == '0') {
		int cpu;
		atomic_long_set(&c_alloc, 0);
		atomic_long_set(&c_free, 0);
		atomic_long_set(&c_full, 0);
		atomic_long_set(&c_unref, 0);
		atomic_long_set(&c_tags, 0);
		for (cpu = 0; cpu < at_ncpu; cpu++)
			memset(&at_cpus[cpu * AT_TAGS], 0,
			       AT_TAGS * sizeof(struct at_counters));
		memset(at_tags, 0, AT_TAGS * sizeof(struct at_tag));
		memset(at_pages, 0, AT_PAGES * sizeof(struct at_pageref));
		for (i = 0; i < AT_PAGES; i++)
			at_pages[i].tag = -1;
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
	unsigned long a;
	int i;

	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) { pr_err("alloc_tag: no kallsyms_lookup_name\n"); return -ENOENT; }
	k_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");

	at_ncpu = nr_cpu_ids > 0 ? nr_cpu_ids : num_possible_cpus();
	at_tags = kcalloc(AT_TAGS, sizeof(struct at_tag), GFP_KERNEL);
	at_cpus = kcalloc((size_t)at_ncpu * AT_TAGS, sizeof(struct at_counters), GFP_KERNEL);
	at_pages = kcalloc(AT_PAGES, sizeof(struct at_pageref), GFP_KERNEL);
	if (!at_tags || !at_cpus || !at_pages) {
		pr_err("alloc_tag: storage allocation failed\n");
		kfree(at_tags); kfree(at_cpus); kfree(at_pages);
		return -ENOMEM;
	}
	for (i = 0; i < AT_PAGES; i++)
		at_pages[i].tag = -1;
	at_tags[AT_FALLBACK].used = 1;
	at_tags[AT_FALLBACK].lr = 0;

	a = kln("__alloc_pages_nodemask");
	if (!a)
		a = kln("__alloc_pages");
	if (!a) {
		pr_err("alloc_tag: __alloc_pages_nodemask unresolved\n");
		atomic_long_inc(&c_unresolved);
	} else {
		memset(&krp_alloc, 0, sizeof(krp_alloc));
		krp_alloc.kp.addr = (kprobe_opcode_t *)a;
		krp_alloc.handler = at_alloc_ret;
		krp_alloc.entry_handler = at_alloc_entry;
		krp_alloc.data_size = sizeof(struct at_pending);
		krp_alloc.maxactive = 64;
		if (register_kretprobe(&krp_alloc)) {
			pr_err("alloc_tag: alloc kretprobe failed\n");
			atomic_long_inc(&c_unresolved);
		} else {
			reg_alloc = 1;
		}
	}
	reg_free = reg_one(&kp_free, "__free_pages", at_free);
	reg_freeok = reg_one(&kp_freeok, "__free_pages_ok", at_freeok);
	reg_unref = reg_one(&kp_unref, "free_unref_page", at_unref);
	reg_commit = reg_one(&kp_commit, "free_unref_page_commit", at_commit);
	if (pcreate && k_srb)
		pde = pcreate("alloc_tag", 0644, NULL, &a_pops);
	pr_err("alloc_tag: ready hooks alloc=%d free=%d proc=%d ncpu=%d\n",
	       reg_alloc, reg_free, pde != NULL, at_ncpu);
	return 0;
}

static void __exit at_exit(void)
{
	if (reg_alloc) unregister_kretprobe(&krp_alloc);
	if (reg_free) unregister_kprobe(&kp_free);
	if (reg_freeok) unregister_kprobe(&kp_freeok);
	if (reg_unref) unregister_kprobe(&kp_unref);
	if (reg_commit) unregister_kprobe(&kp_commit);
	if (pde && k_remove) k_remove(pde);
	kfree(at_tags); kfree(at_cpus); kfree(at_pages);
	pr_err("alloc_tag: exit\n");
}

module_init(at_init);
module_exit(at_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-004 alloc_tag runtime port (7.4 mm/alloc_tag.c semantics): per-callsite per-cpu bytes/calls via kretprobe add-on-success + kprobe sub-on-free");
MODULE_AUTHOR("h2");
