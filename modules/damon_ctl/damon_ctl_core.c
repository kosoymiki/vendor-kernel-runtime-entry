// damon_ctl — F-003 control entry for BACKPORT-7.4 (DAMON is native).
//
// The vendor 5.10 kernel ships CONFIG_DAMON_RECLAIM=y with 21 live sysfs
// parameters under /sys/module/damon_reclaim/parameters/ (15 writable 0600,
// 6 read-only 0400 statistics). /proc/damon_ctl is the full control surface
// for them:
//
//   set <param> <value>    write one of the 15 writable parameters
//                          (enabled accepts 1|0|Y|N; the rest are decimal)
//   get <param>            read any of the 21 parameters into last_value
//   <param> <value>        same as set (covers min_age/aggr_interval/enabled
//                          directly, including the legacy "min_age <us>" form)
//   aggr <us>              legacy shortcut for aggr_interval
//   enabled 1|0            legacy shortcut for the enabled bool
//   0                      reset counters and the last_* record
//
//   cat /proc/damon_ctl    counters + the current value of every parameter
//
// Every file is opened by the kernel itself (filp_open/kernel_read/
// kernel_write/filp_close resolved from kallsyms); every write result is
// counted and read back through sysfs. No DAMON behaviour is reimplemented.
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
#include <linux/spinlock.h>
#include <linux/mutex.h>

typedef unsigned long (*kallsyms_fn)(const char *);
typedef struct proc_dir_entry *(*proc_create_fn)(const char *, umode_t,
	struct proc_dir_entry *, const struct proc_ops *);
typedef void (*proc_remove_fn)(struct proc_dir_entry *);
typedef long (*srb_fn)(void __user *, size_t, loff_t *, const void *, size_t);
typedef long (*swb_fn)(void *, size_t, loff_t *, const void __user *, size_t);
typedef struct file *(*filp_open_fn)(const char *, int, umode_t);
typedef ssize_t (*kernel_write_fn)(struct file *, const void *, size_t, loff_t *);
typedef ssize_t (*kernel_read_fn)(struct file *, void *, size_t, loff_t *);
typedef int (*filp_close_fn)(struct file *, fl_owner_t);

#define DM_DIR "/sys/module/damon_reclaim/parameters/"
#define DM_NPARAMS 21
#define DM_PATH_MAX 96

struct dm_param {
	const char *name;
	u8 rw;
	u8 is_bool;
};

/* Order matches the vendor 5.10 mm/damon/reclaim.c module parameters. */
static const struct dm_param dm_params[DM_NPARAMS] = {
	{ "min_age", 1, 0 },
	{ "quota_ms", 1, 0 },
	{ "quota_sz", 1, 0 },
	{ "quota_reset_interval_ms", 1, 0 },
	{ "wmarks_interval", 1, 0 },
	{ "wmarks_high", 1, 0 },
	{ "wmarks_mid", 1, 0 },
	{ "wmarks_low", 1, 0 },
	{ "sample_interval", 1, 0 },
	{ "aggr_interval", 1, 0 },
	{ "min_nr_regions", 1, 0 },
	{ "max_nr_regions", 1, 0 },
	{ "monitor_region_start", 1, 0 },
	{ "monitor_region_end", 1, 0 },
	{ "kdamond_pid", 0, 0 },
	{ "nr_reclaim_tried_regions", 0, 0 },
	{ "bytes_reclaim_tried_regions", 0, 0 },
	{ "nr_reclaimed_regions", 0, 0 },
	{ "bytes_reclaimed_regions", 0, 0 },
	{ "nr_quota_exceeds", 0, 0 },
	{ "enabled", 1, 1 },
};

static kallsyms_fn kln_fn;
static proc_remove_fn k_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *pde;
static filp_open_fn k_filp_open;
static kernel_write_fn k_kernel_write;
static kernel_read_fn k_kernel_read;
static filp_close_fn k_filp_close;

static atomic_long_t writes_ok = ATOMIC_LONG_INIT(0);
static atomic_long_t writes_fail = ATOMIC_LONG_INIT(0);
static atomic_long_t reads_ok = ATOMIC_LONG_INIT(0);
static atomic_long_t reads_fail = ATOMIC_LONG_INIT(0);
static DEFINE_SPINLOCK(dm_lock);
static DEFINE_MUTEX(dm_mutex);
static int last_cmd;			/* 0 none, 1 set, 2 get, 3 reset */
static char last_param[40];
static char last_value[64];
static long last_rc;

struct dm_buf { char *p; char *end; char b[1400]; };
static void sb_c(struct dm_buf *s, char c) { if (s->p < s->end) *s->p++ = c; *s->p = 0; }
static void sb_s(struct dm_buf *s, const char *t) { while (*t) sb_c(s, *t++); }
static void sb_h(struct dm_buf *s, unsigned long v)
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
static void sb_d(struct dm_buf *s, long v)
{
	unsigned long u = v < 0 ? (unsigned long)-v : (unsigned long)v, d = 1;
	if (v < 0) sb_c(s, '-');
	while (u / d >= 10) d *= 10;
	while (d) { sb_c(s, ('0' + (u / d) % 10)); d /= 10; }
}

static void copy_str(char *dst, const char *src, size_t sz)
{
	size_t i;

	if (!sz)
		return;
	for (i = 0; i + 1 < sz && src[i]; i++)
		dst[i] = src[i];
	dst[i] = '\0';
}

static unsigned long sym_addr(const char *name)
{
	struct kprobe k = { .symbol_name = name };
	unsigned long a = 0;
	if (register_kprobe(&k) == 0) { a = (unsigned long)k.addr; unregister_kprobe(&k); }
	return a;
}
static unsigned long kln(const char *name) { return kln_fn ? kln_fn(name) : sym_addr(name); }

static void publish_last(int cmd, const char *param, const char *value, long rc)
{
	unsigned long flags;

	spin_lock_irqsave(&dm_lock, flags);
	last_cmd = cmd;
	copy_str(last_param, param ? param : "", sizeof(last_param));
	copy_str(last_value, value ? value : "", sizeof(last_value));
	last_rc = rc;
	spin_unlock_irqrestore(&dm_lock, flags);
}

static int param_path(const char *name, char *out, size_t outsz)
{
	size_t dl = sizeof(DM_DIR) - 1, nl = strlen(name), i;

	if (dl + nl + 1 > outsz)
		return -EINVAL;
	for (i = 0; i < dl; i++)
		out[i] = DM_DIR[i];
	for (i = 0; i < nl; i++)
		out[dl + i] = name[i];
	out[dl + nl] = '\0';
	return 0;
}

static int sysfs_write_str(const char *path, const char *val)
{
	struct file *file;
	loff_t pos = 0;
	ssize_t n;
	size_t vl = strlen(val);
	int rc;

	if (!k_filp_open || !k_kernel_write || !k_filp_close)
		return -ENOENT;
	file = k_filp_open(path, O_WRONLY, 0);
	if (IS_ERR(file))
		return PTR_ERR(file);
	n = k_kernel_write(file, val, vl, &pos);
	rc = n < 0 ? (int)n : (n == (ssize_t)vl ? 0 : -EIO);
	k_filp_close(file, NULL);
	return rc;
}

static int sysfs_read_str(const char *path, char *out, size_t outsz)
{
	struct file *file;
	loff_t pos = 0;
	ssize_t n;

	if (!k_filp_open || !k_kernel_read || !k_filp_close || !outsz)
		return -ENOENT;
	file = k_filp_open(path, O_RDONLY, 0);
	if (IS_ERR(file))
		return PTR_ERR(file);
	n = k_kernel_read(file, out, outsz - 1, &pos);
	k_filp_close(file, NULL);
	if (n < 0)
		return (int)n;
	while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' ||
			 out[n - 1] == ' ' || out[n - 1] == '\t'))
		n--;
	out[n] = '\0';
	return n ? 0 : -EIO;
}

static int lookup_param(const char *name)
{
	int i;

	for (i = 0; i < DM_NPARAMS; i++)
		if (!strcmp(dm_params[i].name, name))
			return i;
	return -1;
}

static int parse_ulong(const char *s, unsigned long *out)
{
	unsigned long v = 0;
	int seen = 0;

	while (*s == ' ' || *s == '\t')
		s++;
	while (*s >= '0' && *s <= '9') {
		if (v > (ULONG_MAX - 9) / 10)
			return -EINVAL;
		v = v * 10 + (unsigned long)(*s - '0');
		s++;
		seen = 1;
	}
	while (*s == ' ' || *s == '\t')
		s++;
	if (!seen || *s)
		return -EINVAL;
	*out = v;
	return 0;
}

static int parse_bool_val(const char *s, unsigned long *out)
{
	if (!strcmp(s, "1") || !strcmp(s, "Y") || !strcmp(s, "y") ||
	    !strcmp(s, "on") || !strcmp(s, "true")) {
		*out = 1;
		return 0;
	}
	if (!strcmp(s, "0") || !strcmp(s, "N") || !strcmp(s, "n") ||
	    !strcmp(s, "off") || !strcmp(s, "false")) {
		*out = 0;
		return 0;
	}
	return -EINVAL;
}

static int apply_set(int idx, const char *valtok)
{
	char val[32], req[24], path[DM_PATH_MAX], rb[64];
	unsigned long v = 0;
	int len, rc;

	if (idx < 0 || idx >= DM_NPARAMS)
		return -EINVAL;
	if (!dm_params[idx].rw)
		return -EACCES;
	rc = dm_params[idx].is_bool ? parse_bool_val(valtok, &v)
				    : parse_ulong(valtok, &v);
	if (rc)
		return rc;
	if (dm_params[idx].is_bool) {
		len = snprintf(val, sizeof(val), "%s\n", v ? "Y" : "N");
		len = len > 0 ? len : 1;
		snprintf(req, sizeof(req), "%s", v ? "Y" : "N");
	} else {
		len = snprintf(val, sizeof(val), "%lu\n", v);
		snprintf(req, sizeof(req), "%lu", v);
	}
	if (len <= 0 || len >= (int)sizeof(val))
		return -EINVAL;
	rc = param_path(dm_params[idx].name, path, sizeof(path));
	if (!rc)
		rc = sysfs_write_str(path, val);
	if (!rc) {
		if (sysfs_read_str(path, rb, sizeof(rb)))
			copy_str(rb, req, sizeof(rb));
		atomic_long_inc(&writes_ok);
		publish_last(1, dm_params[idx].name, rb, 0);
	} else {
		atomic_long_inc(&writes_fail);
		publish_last(1, dm_params[idx].name, req, rc);
	}
	return rc;
}

static int apply_get(int idx)
{
	char path[DM_PATH_MAX], rb[64];
	int rc;

	if (idx < 0 || idx >= DM_NPARAMS)
		return -EINVAL;
	rc = param_path(dm_params[idx].name, path, sizeof(path));
	if (!rc)
		rc = sysfs_read_str(path, rb, sizeof(rb));
	if (rc) {
		atomic_long_inc(&reads_fail);
		publish_last(2, dm_params[idx].name, "", rc);
		return rc;
	}
	atomic_long_inc(&reads_ok);
	publish_last(2, dm_params[idx].name, rb, 0);
	return 0;
}

static int is_ws(char c) { return c == ' ' || c == '\t'; }

static ssize_t d_write(struct file *f, const char __user *ubuf, size_t len, loff_t *pp)
{
	char tmp[160];
	char *tok[3], *p;
	int ntok = 0, rc = 0, i;
	long n;

	(void)f;
	if (!k_swb)
		return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0)
		return n;
	if ((size_t)n < (size_t)len)
		return -EINVAL;	/* overlong proc write line */
	tmp[n] = 0;
	while (n > 0 && (tmp[n - 1] == '\n' || tmp[n - 1] == '\r' || is_ws(tmp[n - 1])))
		tmp[--n] = 0;
	mutex_lock(&dm_mutex);
	p = tmp;
	while (ntok < 3) {
		while (*p && is_ws(*p))
			p++;
		if (!*p)
			break;
		tok[ntok++] = p;
		while (*p && !is_ws(*p))
			p++;
		if (*p)
			*p++ = 0;
	}
	if (ntok == 0) {
		rc = -EINVAL;
	} else if (ntok == 1 && !strcmp(tok[0], "0")) {
		atomic_long_set(&writes_ok, 0);
		atomic_long_set(&writes_fail, 0);
		atomic_long_set(&reads_ok, 0);
		atomic_long_set(&reads_fail, 0);
		publish_last(3, "", "", 0);
		rc = 0;
	} else if (ntok == 3 && !strcmp(tok[0], "set")) {
		rc = apply_set(lookup_param(tok[1]), tok[2]);
	} else if (ntok == 2 && !strcmp(tok[0], "get")) {
		rc = apply_get(lookup_param(tok[1]));
	} else if (ntok == 2 && !strcmp(tok[0], "aggr")) {
		/* legacy shortcut kept from 1.0.0: "aggr <us>" -> aggr_interval */
		rc = apply_set(lookup_param("aggr_interval"), tok[1]);
	} else if (ntok == 2) {
		rc = apply_set(lookup_param(tok[0]), tok[1]);
	} else {
		rc = -EINVAL;
	}
	mutex_unlock(&dm_mutex);
	if (rc < 0)
		return rc;
	(void)i;
	return (ssize_t)len;
}

static ssize_t d_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	struct dm_buf s;
	unsigned long flags;
	char lp[40], lv[64], path[DM_PATH_MAX], val[64];
	int lc, i, rw_n = 0, ro_n = 0;
	long lr;

	(void)f;
	mutex_lock(&dm_mutex);
	spin_lock_irqsave(&dm_lock, flags);
	lc = last_cmd;
	copy_str(lp, last_param, sizeof(lp));
	copy_str(lv, last_value, sizeof(lv));
	lr = last_rc;
	spin_unlock_irqrestore(&dm_lock, flags);
	s.p = s.b; s.end = s.b + sizeof(s.b) - 1; *s.p = 0;
	sb_s(&s, "damon_ctl writes_ok="); sb_d(&s, atomic_long_read(&writes_ok));
	sb_s(&s, " writes_fail="); sb_d(&s, atomic_long_read(&writes_fail));
	sb_s(&s, " reads_ok="); sb_d(&s, atomic_long_read(&reads_ok));
	sb_s(&s, " reads_fail="); sb_d(&s, atomic_long_read(&reads_fail));
	sb_s(&s, " last_cmd="); sb_d(&s, lc);
	sb_s(&s, " last_param="); sb_s(&s, lp[0] ? lp : "(none)");
	sb_s(&s, " last_value="); sb_s(&s, lv[0] ? lv : "(none)");
	sb_s(&s, " last_rc="); sb_d(&s, lr);
	for (i = 0; i < DM_NPARAMS; i++) {
		if (dm_params[i].rw)
			rw_n++;
		else
			ro_n++;
	}
	sb_s(&s, "\nparams="); sb_d(&s, DM_NPARAMS);
	sb_s(&s, " rw="); sb_d(&s, rw_n);
	sb_s(&s, " ro="); sb_d(&s, ro_n);
	sb_s(&s, "\n");
	for (i = 0; i < DM_NPARAMS; i++) {
		val[0] = 0;
		if (param_path(dm_params[i].name, path, sizeof(path)) ||
		    sysfs_read_str(path, val, sizeof(val)))
			copy_str(val, "(err)", sizeof(val));
		sb_s(&s, "  ");
		sb_s(&s, dm_params[i].name);
		sb_s(&s, dm_params[i].rw ? (dm_params[i].is_bool ? " bool " : " rw ")
					 : " ro ");
		sb_s(&s, val[0] ? val : "(none)");
		sb_c(&s, '\n');
	}
	sb_s(&s, "cmds: set <param> <value> | get <param> | <param> <value> | 0=reset\n");
	sb_s(&s, "resolved: filp_open="); sb_h(&s, (unsigned long)k_filp_open);
	sb_s(&s, " kernel_write="); sb_h(&s, (unsigned long)k_kernel_write);
	sb_s(&s, " kernel_read="); sb_h(&s, (unsigned long)k_kernel_read);
	sb_s(&s, " filp_close="); sb_h(&s, (unsigned long)k_filp_close);
	sb_s(&s, "\n");
	mutex_unlock(&dm_mutex);
	if (!k_srb)
		return -EIO;
	return k_srb(buf, len, off, s.b, (size_t)(s.p - s.b));
}

static const struct proc_ops d_pops = { .proc_read = d_read, .proc_write = d_write };

static int __init damonctl_init(void)
{
	proc_create_fn pcreate;

	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) {
		pr_err("damon_ctl: no kallsyms_lookup_name\n");
		return -ENOENT;
	}
	k_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");
	k_filp_open = (filp_open_fn)kln("filp_open");
	k_kernel_write = (kernel_write_fn)kln("kernel_write");
	k_kernel_read = (kernel_read_fn)kln("kernel_read");
	k_filp_close = (filp_close_fn)kln("filp_close");
	if (pcreate && k_srb)
		pde = pcreate("damon_ctl", 0644, NULL, &d_pops);
	pr_err("damon_ctl: ready proc=%d params=%d filp_open=%px kernel_write=%px kernel_read=%px filp_close=%px\n",
	       pde != NULL, DM_NPARAMS, (void *)k_filp_open, (void *)k_kernel_write,
	       (void *)k_kernel_read, (void *)k_filp_close);
	return 0;
}

static void __exit damonctl_exit(void)
{
	if (pde && k_remove)
		k_remove(pde);
	pr_err("damon_ctl: exit\n");
}

module_init(damonctl_init);
module_exit(damonctl_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-003 DAMON_RECLAIM full sysfs parameter control (BACKPORT-7.4)");
MODULE_AUTHOR("h2");
