// cachestat_mod — F-011 cachestat entry point for BACKPORT-7.4.
//
// The 7.4 cachestat(2) syscall (nr 451) cannot be table-patched on this
// kernel: the native arm64 sys_call_table has 449 entries (measured from
// the Image kallsyms next-symbol gap), so slot 451 is out of bounds.
// This module therefore provides the same accounting through a procfs
// entry point with the real 7.4 semantics: query a file range by path
// and count present / uptodate / dirty / writeback pages via pagecache_get_page
// (find_get_page is a static inline wrapper of it) and the kernel's own page flag accessors (PageUptodate/PageDirty/
// PageWriteback — never a raw flags-word read). The boundary is reported
// honestly in /proc.
//
//   echo "path start_nr nr_pages" > /proc/cachestat_mod
//   cat /proc/cachestat_mod
//
// Write "0" resets the last-query results. nr_pages is capped at 65536.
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
#include <linux/pagemap.h>
#include <linux/page-flags.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>

typedef unsigned long (*kallsyms_fn)(const char *);
typedef struct proc_dir_entry *(*proc_create_fn)(const char *, umode_t,
	struct proc_dir_entry *, const struct proc_ops *);
typedef void (*proc_remove_fn)(struct proc_dir_entry *);
typedef long (*srb_fn)(void __user *, size_t, loff_t *, const void *, size_t);
typedef long (*swb_fn)(void *, size_t, loff_t *, const void __user *, size_t);
typedef struct file *(*filp_open_fn)(const char *, int, umode_t);
typedef int (*filp_close_fn)(struct file *, fl_owner_t);
typedef struct page *(*pagecache_get_page_fn)(struct address_space *, pgoff_t, int, gfp_t);
typedef void (*put_page_fn)(struct page *);

#define TABLE_ENTRIES_MEASURED 449
#define MAX_QUERY_NR 65536UL

static kallsyms_fn kln_fn;
static proc_remove_fn k_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *pde;
static filp_open_fn k_filp_open;
static filp_close_fn k_filp_close;
static pagecache_get_page_fn k_pcache_get_page;
static put_page_fn k_put_page;
static unsigned long sys_call_table_addr;
static unsigned long ni_syscall_addr;

static atomic_long_t queries_ok = ATOMIC_LONG_INIT(0);
static atomic_long_t queries_fail = ATOMIC_LONG_INIT(0);
static DEFINE_SPINLOCK(cs_lock);
static DEFINE_MUTEX(cs_mutex);
static char last_path[256];
static unsigned long last_start, last_nr, last_present, last_uptodate;
static unsigned long last_dirty, last_writeback;
static long last_rc;

struct cs_buf { char *p; char *end; char b[1024]; };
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

static void publish_result(const char *path, unsigned long start, unsigned long nr,
			   unsigned long present, unsigned long uptodate,
			   unsigned long dirty, unsigned long writeback, long rc)
{
	unsigned long flags;
	int i;

	spin_lock_irqsave(&cs_lock, flags);
	for (i = 0; i < 255 && path[i]; i++)
		last_path[i] = path[i];
	last_path[i] = '\0';
	last_start = start;
	last_nr = nr;
	last_present = present;
	last_uptodate = uptodate;
	last_dirty = dirty;
	last_writeback = writeback;
	last_rc = rc;
	spin_unlock_irqrestore(&cs_lock, flags);
}

static int run_query(const char *path, unsigned long start, unsigned long nr)
{
	struct file *file;
	struct address_space *mapping;
	unsigned long i, present = 0, uptodate = 0, dirty = 0, writeback = 0;

	if (!k_filp_open || !k_filp_close || !k_pcache_get_page || !k_put_page)
		return -ENOENT;
	file = k_filp_open(path, O_RDONLY, 0);
	if (IS_ERR(file))
		return PTR_ERR(file);
	mapping = file->f_mapping;
	for (i = 0; i < nr; i++) {
		struct page *page = k_pcache_get_page(mapping, (pgoff_t)(start + i), 0, 0);
		if (!page)
			continue;
		present++;
		if (PageUptodate(page))
			uptodate++;
		if (PageDirty(page))
			dirty++;
		if (PageWriteback(page))
			writeback++;
		k_put_page(page);
	}
	k_filp_close(file, NULL);
	publish_result(path, start, nr, present, uptodate, dirty, writeback, 0);
	atomic_long_inc(&queries_ok);
	return 0;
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
	unsigned long st, nr, pr, ut, di, wb;
	long rc;

	(void)f;
	s.p = s.b; s.end = s.b + sizeof(s.b) - 1; *s.p = 0;
	spin_lock_irqsave(&cs_lock, flags);
	memcpy(path, last_path, sizeof(path));
	st = last_start; nr = last_nr; pr = last_present; ut = last_uptodate;
	di = last_dirty; wb = last_writeback; rc = last_rc;
	spin_unlock_irqrestore(&cs_lock, flags);
	sb_s(&s, "cachestat_mod queries_ok=");
	sb_d(&s, (long)atomic_long_read(&queries_ok));
	sb_s(&s, " queries_fail=");
	sb_d(&s, (long)atomic_long_read(&queries_fail));
	sb_s(&s, "\nsys_call_table="); sb_h(&s, sys_call_table_addr);
	sb_s(&s, " ni_syscall="); sb_h(&s, ni_syscall_addr);
	sb_s(&s, " table_entries_measured="); sb_d(&s, TABLE_ENTRIES_MEASURED);
	sb_s(&s, " nr_cachestat_7_4=451 table_patch=not-attempted (slot out of bounds)\n");
	sb_s(&s, "pagecache_get_page="); sb_h(&s, (unsigned long)k_pcache_get_page);
	sb_s(&s, " put_page="); sb_h(&s, (unsigned long)k_put_page);
	sb_s(&s, "\nlast_path="); sb_s(&s, path[0] ? path : "(none)");
	sb_s(&s, " start="); sb_d(&s, (long)st);
	sb_s(&s, " nr="); sb_d(&s, (long)nr);
	sb_s(&s, " rc="); sb_d(&s, rc);
	sb_s(&s, "\npresent="); sb_d(&s, (long)pr);
	sb_s(&s, " uptodate="); sb_d(&s, (long)ut);
	sb_s(&s, " dirty="); sb_d(&s, (long)di);
	sb_s(&s, " writeback="); sb_d(&s, (long)wb);
	sb_s(&s, "\ncmd: <path> <start_nr> <nr_pages> | 0=reset results\n");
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
	if (n < 0) return (ssize_t)len;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	while (n > 0 && (tmp[n - 1] == '\n' || tmp[n - 1] == '\r' || tmp[n - 1] == ' '))
		tmp[--n] = '\0';
	mutex_lock(&cs_mutex);
	if (!strcmp(tmp, "0")) {
		unsigned long flags;
		spin_lock_irqsave(&cs_lock, flags);
		last_path[0] = '\0';
		last_start = last_nr = last_present = last_uptodate = 0;
		last_dirty = last_writeback = 0;
		last_rc = 0;
		spin_unlock_irqrestore(&cs_lock, flags);
		mutex_unlock(&cs_mutex);
		return (ssize_t)len;
	}
	rc = parse_query(tmp, path, sizeof(path), &start, &nr);
	if (rc) { mutex_unlock(&cs_mutex); return rc; }
	if (nr == 0 || nr > MAX_QUERY_NR) { mutex_unlock(&cs_mutex); return -EINVAL; }
	rc = run_query(path, start, nr);
	if (rc) {
		atomic_long_inc(&queries_fail);
		publish_result(path, start, nr, 0, 0, 0, 0, rc);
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
	/* find_get_page is static inline -> pagecache_get_page(mapping, idx, 0, 0) */
	k_pcache_get_page = (pagecache_get_page_fn)kln("pagecache_get_page");
	k_put_page = (put_page_fn)kln("put_page");
	if (pcreate && k_srb)
		pde = pcreate("cachestat_mod", 0644, NULL, &cs_pops);
	pr_err("cachestat_mod: ready proc=%d pagecache_get_page=%px put_page=%px table=%px\n",
	       pde != NULL, (void *)k_pcache_get_page, (void *)k_put_page,
	       (void *)sys_call_table_addr);
	return 0;
}

static void __exit cs_exit(void)
{
	if (pde && k_remove) k_remove(pde);
	pr_err("cachestat_mod: exit\n");
}

module_init(cs_init);
module_exit(cs_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-011 cachestat range accounting via find_get_page (BACKPORT-7.4 deep entry)");
MODULE_AUTHOR("h2");
