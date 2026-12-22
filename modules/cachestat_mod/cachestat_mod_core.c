// cachestat_mod — F-011: a full 7.4 filemap_cachestat() port for vendor 5.10.236.
//
// The 7.4 cachestat(2) syscall is slot 451; the native arm64 sys_call_table has
// 449 entries (measured from the Image kallsyms next-symbol gap), so the slot
// cannot be patched. /proc/cachestat_mod exposes the exact same accounting:
// query a file range by path and report the 7.4 `struct cachestat` fields:
//
//   nr_cache             pages present in the page cache in the range
//   nr_dirty             pages marked PAGECACHE_TAG_DIRTY
//   nr_writeback         pages marked PAGECACHE_TAG_WRITEBACK
//   nr_evicted           shadow (evicted) entries in the range
//   nr_recently_evicted  shadows that pass the 7.4 workingset_test_recent()
//
// Ported 7.4 dependencies:
//   * mm/filemap.c:filemap_cachestat() — RCU-protected XArray walk over
//     mapping->i_pages between first_index and last_index, boundary clamping
//     for entries straddling the range, xa_is_value() shadows, xas_get_mark()
//     for PAGECACHE_TAG_DIRTY / PAGECACHE_TAG_WRITEBACK;
//   * lib/xarray.c:xas_get_order() — entry order from the sibling slots of the
//     current leaf node plus the node shift, with no page dereference (the
//     vendor 5.10 xarray has no xas_get_order; 7.4 xarray.c:1923 is ported
//     verbatim as cs_xas_get_order);
//   * mm/workingset.c:workingset_test_recent(shadow, file=true) — the 5.10
//     shadow layout (pack_shadow/unpack_shadow: memcgid, node id, 62-bit
//     eviction timestamp, workingset bit; bucket_order is 0 on 64-bit because
//     timestamp_bits = BITS_PER_LONG - EVICTION_SHIFT = 62) decoded in the
//     module and compared with the eviction memcg's lruvec nonresident_age
//     against the workingset size (NR_ACTIVE_FILE, plus NR_ACTIVE_ANON and
//     NR_INACTIVE_ANON when the memcg has swap pages), like 7.4.
//
// 5.10 boundaries, reported in /proc: shmem xarray value entries are swap
// entries, and the 5.10 swap cache keeps no workingset shadow (swap_cache_get_
// shadow does not exist) -> they are counted in nr_evicted and cannot be
// classified recently-evicted. hugetlbfs -> -EOPNOTSUPP, DAX -> all zeros (7.4).
//
// Kernel helpers are resolved at load time via kallsyms, so the module has no
// link-time kernel imports: xas_find, xas_get_mark, xas_pause, cond_resched,
// mem_cgroup_from_id, mem_cgroup_get_nr_swap_pages, contig_page_data.
//
//   echo "<path> <start_nr> <nr_pages>" > /proc/cachestat_mod   (nr <= 65536)
//   echo "pin <path>" > /proc/cachestat_mod   # hold the inode/mapping like an
//                                             # open fd (keeps shadows alive
//                                             # across pressure)
//   echo unpin > /proc/cachestat_mod
//   cat /proc/cachestat_mod
//   echo 0 > /proc/cachestat_mod    # reset the last result
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include <linux/atomic.h>
#include <linux/fs.h>
#include <linux/err.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/pagemap.h>
#include <linux/page-flags.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/mm.h>
#include <linux/mmzone.h>
#include <linux/xarray.h>
#include <linux/rcupdate.h>
#include <linux/magic.h>
#include <linux/numa.h>
#include <linux/dax.h>
#include <linux/memcontrol.h>

typedef unsigned long (*kallsyms_fn)(const char *);
typedef struct proc_dir_entry *(*proc_create_fn)(const char *, umode_t,
	struct proc_dir_entry *, const struct proc_ops *);
typedef void (*proc_remove_fn)(struct proc_dir_entry *);
typedef long (*srb_fn)(void __user *, size_t, loff_t *, const void *, size_t);
typedef long (*swb_fn)(void *, size_t, loff_t *, const void __user *, size_t);
typedef struct file *(*filp_open_fn)(const char *, int, umode_t);
typedef int (*filp_close_fn)(struct file *, fl_owner_t);
typedef void *(*xas_find_fn)(struct xa_state *, unsigned long);
typedef bool (*xas_get_mark_fn)(const struct xa_state *, xa_mark_t);
typedef void (*xas_pause_fn)(struct xa_state *);
typedef int (*cond_resched_fn)(void);
typedef struct mem_cgroup *(*memcg_from_id_fn)(unsigned short);
typedef long (*memcg_nr_swap_fn)(struct mem_cgroup *);

#define TABLE_ENTRIES_MEASURED 449
#define MAX_QUERY_NR 65536UL
/* 7.4 mm/workingset.c EVICTION_SHIFT / EVICTION_MASK (WORKINGSET_SHIFT = 1). */
#define CS_EVICTION_SHIFT ((BITS_PER_LONG - BITS_PER_XA_VALUE) + 1)
#define CS_EVICTION_MASK (~0UL >> CS_EVICTION_SHIFT)

static kallsyms_fn kln_fn;
static proc_remove_fn k_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *pde;
static filp_open_fn k_filp_open;
static filp_close_fn k_filp_close;
static xas_find_fn k_xas_find;
static xas_get_mark_fn k_xas_get_mark;
static xas_pause_fn k_xas_pause;
static cond_resched_fn k_cond_resched;
static memcg_from_id_fn k_memcg_from_id;
static memcg_nr_swap_fn k_memcg_nr_swap;
static void *k_contig_pgdat;
static struct file *cs_pinned;
static unsigned long sys_call_table_addr;
static unsigned long ni_syscall_addr;

static atomic_long_t queries_ok = ATOMIC_LONG_INIT(0);
static atomic_long_t queries_fail = ATOMIC_LONG_INIT(0);
static DEFINE_SPINLOCK(cs_lock);
static DEFINE_MUTEX(cs_mutex);
static char last_path[256];
static unsigned long last_start, last_nr;
static unsigned long last_cache, last_dirty, last_writeback;
static unsigned long last_evicted, last_recent;
static long last_rc;

struct cs_buf { char *p; char *end; char b[1600]; };
static void sb_c(struct cs_buf *s, char c) { if (s->p < s->end) *s->p++ = c; *s->p = 0; }
static void sb_s(struct cs_buf *s, const char *t) { while (*t) sb_c(s, *t++); }
static void sb_h(struct cs_buf *s, unsigned long v)
{
	int sh, st = 0;
	sb_s(s, "0x");
	for (sh = (int)(sizeof(unsigned long) * 8) - 4; sh >= 0; sh -= 4) {
		unsigned n = (v >> sh) & 0xf;
		char c = n < 10 ? ('0' + n) : ('a' + n - 10);
		if (!st && c == '0' && sh) continue;
		st = 1; sb_c(s, c);
	}
}
static void sb_d(struct cs_buf *s, long v)
{
	unsigned long u = v < 0 ? (unsigned long)-v : (unsigned long)v, d = 1;
	if (v < 0) sb_c(s, '-');
	while (u / d >= 10) d *= 10;
	while (d) { sb_c(s, ('0' + (u / d) % 10)); d /= 10; }
}
static unsigned long sym_addr(const char *name)
{
	struct kprobe k = { .symbol_name = name };
	unsigned long a = 0;
	if (register_kprobe(&k) == 0) { a = (unsigned long)k.addr; unregister_kprobe(&k); }
	return a;
}
static unsigned long kln(const char *name) { return kln_fn ? kln_fn(name) : sym_addr(name); }

/* 7.4 lib/xarray.c:1923 xas_get_order(), ported verbatim: called after
 * xas_find() with the state pointing at a non-sibling entry. */
static int cs_xas_get_order(struct xa_state *xas)
{
	int order = 0;

	if (!xas->xa_node)
		return 0;
	for (;;) {
		unsigned int slot = xas->xa_offset + (1 << order);

		if (slot >= XA_CHUNK_SIZE)
			break;
		if (!xa_is_sibling(xa_entry(xas->xa, xas->xa_node, slot)))
			break;
		order++;
	}
	order += xas->xa_node->shift;
	return order;
}

/* lruvec_page_state() for a mem_cgroup_per_node lruvec (5.10 memcontrol.h). */
static unsigned long cs_lruvec_stat(struct mem_cgroup_per_node *pn,
				    enum node_stat_item idx)
{
	long x = atomic_long_read(&pn->lruvec_stat[idx]);

#ifdef CONFIG_SMP
	if (x < 0)
		x = 0;
#endif
	return (unsigned long)x;
}

/* 7.4 mm/workingset.c workingset_test_recent(shadow, file=true) on the 5.10
 * shadow layout. Called inside the xarray walk's RCU read section. */
static bool cs_shadow_recent(void *shadow)
{
	unsigned long entry = xa_to_value(shadow);
	unsigned long eviction, refault, refault_distance, workingset_size;
	struct mem_cgroup *memcg;
	struct mem_cgroup_per_node *pn;
	struct pglist_data *pgdat;
	int memcgid, nid;

	/* bucket_order == 0 on 64-bit: timestamp_bits = 62. */
	if (BITS_PER_LONG != 64)
		return false;
	entry >>= 1;			/* workingset bit */
	nid = (int)(entry & ((1UL << NODES_SHIFT) - 1));
	entry >>= NODES_SHIFT;
	memcgid = (int)(entry & ((1UL << MEM_CGROUP_ID_SHIFT) - 1));
	entry >>= MEM_CGROUP_ID_SHIFT;
	eviction = entry;		/* << bucket_order (0) */
	if (NODES_SHIFT && nid != 0)
		return false;		/* single-node target: no pgdat lookup */
	if (!k_memcg_from_id || !k_memcg_nr_swap)
		return false;
	pgdat = (struct pglist_data *)k_contig_pgdat;
	if (!pgdat)
		return false;
	memcg = k_memcg_from_id((unsigned short)memcgid);
	if (!memcg)
		return false;
	pn = memcg->nodeinfo[pgdat->node_id];
	if (!pn)
		return false;
	refault = (unsigned long)atomic_long_read(&pn->lruvec.nonresident_age);
	refault_distance = (refault - eviction) & CS_EVICTION_MASK;
	workingset_size = cs_lruvec_stat(pn, NR_ACTIVE_FILE);
	if (k_memcg_nr_swap(memcg) > 0) {
		workingset_size += cs_lruvec_stat(pn, NR_ACTIVE_ANON);
		workingset_size += cs_lruvec_stat(pn, NR_INACTIVE_ANON);
	}
	return refault_distance <= workingset_size;
}

static void publish_result(const char *path, unsigned long start, unsigned long nr,
			   unsigned long cache, unsigned long dirty,
			   unsigned long writeback, unsigned long evicted,
			   unsigned long recent, long rc)
{
	unsigned long flags;
	int i;

	spin_lock_irqsave(&cs_lock, flags);
	for (i = 0; i < 255 && path[i]; i++)
		last_path[i] = path[i];
	last_path[i] = '\0';
	last_start = start;
	last_nr = nr;
	last_cache = cache;
	last_dirty = dirty;
	last_writeback = writeback;
	last_evicted = evicted;
	last_recent = recent;
	last_rc = rc;
	spin_unlock_irqrestore(&cs_lock, flags);
}

/* 7.4 filemap_cachestat(mapping, first_index, last_index, &cs). */
static void cs_cachestat(struct address_space *mapping, unsigned long first_index,
			 unsigned long last_index, bool is_shmem,
			 unsigned long *nr_cache, unsigned long *nr_dirty,
			 unsigned long *nr_writeback, unsigned long *nr_evicted,
			 unsigned long *nr_recent)
{
	void *entry;

	XA_STATE(xas, &mapping->i_pages, first_index);
	rcu_read_lock();
	entry = k_xas_find(&xas, last_index);
	while (entry) {
		unsigned long nr_pages, folio_first, folio_last;
		int order;

		if (xas_retry(&xas, entry)) {
			entry = k_xas_find(&xas, last_index);
			continue;
		}
		order = cs_xas_get_order(&xas);
		nr_pages = 1UL << order;
		folio_first = xas.xa_index & ~(nr_pages - 1);
		folio_last = folio_first + nr_pages - 1;
		/* Entries might straddle the range boundaries. */
		if (folio_first < first_index)
			nr_pages -= first_index - folio_first;
		if (folio_last > last_index)
			nr_pages -= folio_last - last_index;

		if (xa_is_value(entry)) {
			/* evicted: a workingset shadow (regular files) or a
			 * swap entry (shmem; 5.10 keeps no shadow for those) */
			*nr_evicted += nr_pages;
			if (!is_shmem && cs_shadow_recent(entry))
				*nr_recent += nr_pages;
		} else {
			*nr_cache += nr_pages;
			if (k_xas_get_mark(&xas, PAGECACHE_TAG_DIRTY))
				*nr_dirty += nr_pages;
			if (k_xas_get_mark(&xas, PAGECACHE_TAG_WRITEBACK))
				*nr_writeback += nr_pages;
		}
		if (need_resched()) {
			if (k_xas_pause)
				k_xas_pause(&xas);
			rcu_read_unlock();
			if (k_cond_resched)
				k_cond_resched();
			rcu_read_lock();
		}
		entry = k_xas_find(&xas, last_index);
	}
	rcu_read_unlock();
}

static int run_query(const char *path, unsigned long start, unsigned long nr)
{
	struct file *file;
	struct address_space *mapping;
	struct inode *inode;
	unsigned long nr_cache = 0, nr_dirty = 0, nr_writeback = 0;
	unsigned long nr_evicted = 0, nr_recent = 0;
	unsigned long last_index;
	bool is_shmem;
	int rc = 0;

	if (!k_filp_open || !k_filp_close || !k_xas_find || !k_xas_get_mark)
		return -ENOENT;
	if (start > ULONG_MAX - (nr - 1))
		return -EINVAL;
	last_index = start + nr - 1;
	file = k_filp_open(path, O_RDONLY, 0);
	if (IS_ERR(file))
		return PTR_ERR(file);
	inode = file->f_inode;
	if (inode->i_sb && inode->i_sb->s_magic == HUGETLBFS_MAGIC) {
		rc = -EOPNOTSUPP;	/* 7.4: hugetlbfs is not supported */
		goto out_close;
	}
	mapping = file->f_mapping;
	is_shmem = inode->i_sb && inode->i_sb->s_magic == TMPFS_MAGIC;
	if (!dax_mapping(mapping))
		cs_cachestat(mapping, start, last_index, is_shmem,
			     &nr_cache, &nr_dirty, &nr_writeback,
			     &nr_evicted, &nr_recent);
	/* DAX mappings have no page cache: all zeros (7.4). */
	publish_result(path, start, nr, nr_cache, nr_dirty, nr_writeback,
		       nr_evicted, nr_recent, 0);
	atomic_long_inc(&queries_ok);
out_close:
	k_filp_close(file, NULL);
	return rc;
}

static int parse_u(const char **pp, unsigned long *out)
{
	const char *p = *pp;
	unsigned long v = 0;
	int seen = 0;

	while (*p == ' ')
		p++;
	while (*p >= '0' && *p <= '9') {
		if (v > (ULONG_MAX - 9) / 10)
			return -EINVAL;
		v = v * 10 + (unsigned long)(*p - '0');
		p++;
		seen = 1;
	}
	if (!seen)
		return -EINVAL;
	*pp = p;
	*out = v;
	return 0;
}

static int parse_query(char *tmp, char *path_out, size_t path_sz,
		       unsigned long *start_out, unsigned long *nr_out)
{
	char *p = tmp, *end;
	int rc;

	while (*p == ' ')
		p++;
	end = strchr(p, ' ');
	if (!end || end == p || (size_t)(end - p) >= path_sz)
		return -EINVAL;
	memcpy(path_out, p, (size_t)(end - p));
	path_out[end - p] = '\0';
	p = end + 1;
	rc = parse_u((const char **)&p, start_out);
	if (rc)
		return rc;
	rc = parse_u((const char **)&p, nr_out);
	if (rc)
		return rc;
	while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
		p++;
	return *p ? -EINVAL : 0;
}

static ssize_t cs_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	struct cs_buf s;
	unsigned long flags;
	char path[256];
	unsigned long st, nr, ca, di, wb, ev, re;
	long rc;

	(void)f;
	s.p = s.b; s.end = s.b + sizeof(s.b) - 1; *s.p = 0;
	spin_lock_irqsave(&cs_lock, flags);
	memcpy(path, last_path, sizeof(path));
	st = last_start; nr = last_nr;
	ca = last_cache; di = last_dirty; wb = last_writeback;
	ev = last_evicted; re = last_recent; rc = last_rc;
	spin_unlock_irqrestore(&cs_lock, flags);
	sb_s(&s, "cachestat_mod queries_ok=");
	sb_d(&s, (long)atomic_long_read(&queries_ok));
	sb_s(&s, " queries_fail=");
	sb_d(&s, (long)atomic_long_read(&queries_fail));
	sb_s(&s, " last_rc="); sb_d(&s, rc);
	sb_s(&s, " pinned="); sb_d(&s, cs_pinned ? 1 : 0);
	sb_s(&s, "\nboundary: sys_call_table="); sb_h(&s, sys_call_table_addr);
	sb_s(&s, " ni_syscall="); sb_h(&s, ni_syscall_addr);
	sb_s(&s, " table_entries_measured="); sb_d(&s, TABLE_ENTRIES_MEASURED);
	sb_s(&s, " nr_cachestat_7_4=451 table_patch=not-attempted (slot out of bounds)");
	sb_s(&s, "\nport: filemap_cachestat=7.4(mm/filemap.c) xas_get_order=7.4(lib/xarray.c) workingset_test_recent=7.4(mm/workingset.c, file=true)\n");
	sb_s(&s, "resolved: filp_open="); sb_h(&s, (unsigned long)k_filp_open);
	sb_s(&s, " xas_find="); sb_h(&s, (unsigned long)k_xas_find);
	sb_s(&s, " xas_get_mark="); sb_h(&s, (unsigned long)k_xas_get_mark);
	sb_s(&s, " xas_pause="); sb_h(&s, (unsigned long)k_xas_pause);
	sb_s(&s, " cond_resched=");
	if (k_cond_resched)
		sb_h(&s, (unsigned long)k_cond_resched);
	else
		sb_s(&s, "n/a(preempt)");
	sb_s(&s, "\nresolved2: mem_cgroup_from_id="); sb_h(&s, (unsigned long)k_memcg_from_id);
	sb_s(&s, " mem_cgroup_get_nr_swap_pages="); sb_h(&s, (unsigned long)k_memcg_nr_swap);
	sb_s(&s, " contig_page_data="); sb_h(&s, (unsigned long)k_contig_pgdat);
	sb_s(&s, "\nlast_path="); sb_s(&s, path[0] ? path : "(none)");
	sb_s(&s, " start="); sb_d(&s, (long)st);
	sb_s(&s, " nr="); sb_d(&s, (long)nr);
	sb_s(&s, "\nnr_cache="); sb_d(&s, (long)ca);
	sb_s(&s, " nr_dirty="); sb_d(&s, (long)di);
	sb_s(&s, " nr_writeback="); sb_d(&s, (long)wb);
	sb_s(&s, " nr_evicted="); sb_d(&s, (long)ev);
	sb_s(&s, " nr_recently_evicted="); sb_d(&s, (long)re);
	sb_s(&s, "\ncmd: <path> <start_nr> <nr_pages> | pin <path> | unpin | 0=reset result\n");
	if (!k_srb) return -EIO;
	return k_srb(buf, len, off, s.b, (size_t)(s.p - s.b));
}

static ssize_t cs_write(struct file *f, const char __user *ubuf, size_t len, loff_t *pp)
{
	char tmp[384]; char path[256];
	unsigned long start, nr;
	long n;
	int rc;
	(void)f;
	if (!k_swb) return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0) return n;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	while (n > 0 && (tmp[n - 1] == '\n' || tmp[n - 1] == '\r' || tmp[n - 1] == ' '))
		tmp[--n] = '\0';
	mutex_lock(&cs_mutex);
	if (!strcmp(tmp, "0")) {
		unsigned long flags;
		spin_lock_irqsave(&cs_lock, flags);
		last_path[0] = '\0';
		last_start = last_nr = 0;
		last_cache = last_dirty = last_writeback = 0;
		last_evicted = last_recent = 0;
		last_rc = 0;
		spin_unlock_irqrestore(&cs_lock, flags);
		mutex_unlock(&cs_mutex);
		return (ssize_t)len;
	}
	if (!strcmp(tmp, "unpin")) {
		if (cs_pinned) {
			k_filp_close(cs_pinned, NULL);
			cs_pinned = NULL;
		}
		mutex_unlock(&cs_mutex);
		return (ssize_t)len;
	}
	if (!strncmp(tmp, "pin ", 4)) {
		const char *pp = tmp + 4;
		struct file *nf;

		if (!*pp || strchr(pp, ' ')) {
			mutex_unlock(&cs_mutex);
			return -EINVAL;
		}
		if (!k_filp_open || !k_filp_close) {
			mutex_unlock(&cs_mutex);
			return -ENOENT;
		}
		nf = k_filp_open(pp, O_RDONLY, 0);
		if (IS_ERR(nf)) {
			rc = PTR_ERR(nf);
			mutex_unlock(&cs_mutex);
			return rc;
		}
		if (cs_pinned)
			k_filp_close(cs_pinned, NULL);
		cs_pinned = nf;
		mutex_unlock(&cs_mutex);
		return (ssize_t)len;
	}
	rc = parse_query(tmp, path, sizeof(path), &start, &nr);
	if (rc) { mutex_unlock(&cs_mutex); return rc; }
	if (nr == 0 || nr > MAX_QUERY_NR) { mutex_unlock(&cs_mutex); return -EINVAL; }
	rc = run_query(path, start, nr);
	if (rc) {
		atomic_long_inc(&queries_fail);
		publish_result(path, start, nr, 0, 0, 0, 0, 0, rc);
	}
	mutex_unlock(&cs_mutex);
	return rc ? rc : (ssize_t)len;
}

static const struct proc_ops cs_pops = { .proc_read = cs_read, .proc_write = cs_write };

static int __init cs_init(void)
{
	proc_create_fn pcreate;

	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) { pr_err("cachestat_mod: no kallsyms_lookup_name\n"); return -ENOENT; }
	k_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");
	sys_call_table_addr = kln("sys_call_table");
	ni_syscall_addr = kln("__arm64_sys_ni_syscall");
	k_filp_open = (filp_open_fn)kln("filp_open");
	k_filp_close = (filp_close_fn)kln("filp_close");
	k_xas_find = (xas_find_fn)kln("xas_find");
	k_xas_get_mark = (xas_get_mark_fn)kln("xas_get_mark");
	k_xas_pause = (xas_pause_fn)kln("xas_pause");
	k_cond_resched = (cond_resched_fn)kln("cond_resched");
	k_memcg_from_id = (memcg_from_id_fn)kln("mem_cgroup_from_id");
	k_memcg_nr_swap = (memcg_nr_swap_fn)kln("mem_cgroup_get_nr_swap_pages");
	k_contig_pgdat = (void *)kln("contig_page_data");
	if (pcreate && k_srb)
		pde = pcreate("cachestat_mod", 0644, NULL, &cs_pops);
	pr_err("cachestat_mod: ready proc=%d xas_find=%px xas_get_mark=%px memcg=%px swap=%px pgdat=%px\n",
	       pde != NULL, (void *)k_xas_find, (void *)k_xas_get_mark,
	       (void *)k_memcg_from_id, (void *)k_memcg_nr_swap, k_contig_pgdat);
	return 0;
}

static void __exit cs_exit(void)
{
	if (cs_pinned)
		k_filp_close(cs_pinned, NULL);
	if (pde && k_remove) k_remove(pde);
	pr_err("cachestat_mod: exit\n");
}

module_init(cs_init);
module_exit(cs_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-011 cachestat: full 7.4 filemap_cachestat port (xarray walk, shadow eviction, marks) (BACKPORT-7.4 deep entry)");
MODULE_AUTHOR("h2");
