// damon_ctl — F-003 control entry for BACKPORT-7.4 (DAMON is native).
//
// The vendor 5.10 kernel already ships CONFIG_DAMON_RECLAIM with live
// sysfs parameters under /sys/module/damon_reclaim/parameters/. This
// module is the runtime-entry control surface for it: /proc/damon_ctl
// writes accept min_age, aggr and enabled commands and apply them to the
// real sysfs knobs via filp_open/kernel_write, with every result counted
// and read back. No DAMON behavior is reimplemented; the native kernel
// mechanism is driven directly.
//
// Commands (write to /proc/damon_ctl):
//   min_age <us>     -> parameters/min_age
//   aggr <us>        -> parameters/aggr_interval
//   enabled 1|0      -> parameters/enabled (Y/N)
//   0                -> reset counters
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
typedef int (*filp_close_fn)(struct file *, fl_owner_t);

#define PATH_MIN_AGE "/sys/module/damon_reclaim/parameters/min_age"
#define PATH_AGGR    "/sys/module/damon_reclaim/parameters/aggr_interval"
#define PATH_ENABLED "/sys/module/damon_reclaim/parameters/enabled"

enum damon_cmd { CMD_NONE = 0, CMD_MIN_AGE = 1, CMD_AGGR = 2, CMD_ENABLED = 3 };

static kallsyms_fn kln_fn;
static proc_remove_fn k_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *pde;
static filp_open_fn k_filp_open;
static kernel_write_fn k_kernel_write;
static filp_close_fn k_filp_close;

static atomic_long_t writes_ok = ATOMIC_LONG_INIT(0);
static atomic_long_t writes_fail = ATOMIC_LONG_INIT(0);
static DEFINE_SPINLOCK(dm_lock);
static DEFINE_MUTEX(dm_mutex);
static int last_cmd;
static unsigned long last_value;
static long last_rc;

struct dm_buf { char *p; char *end; char b[512]; };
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
static unsigned long sym_addr(const char *name)
{
	struct kprobe k = { .symbol_name = name };
	unsigned long a = 0;
	if (register_kprobe(&k) == 0) { a = (unsigned long)k.addr; unregister_kprobe(&k); }
	return a;
}
static unsigned long kln(const char *name) { return kln_fn ? kln_fn(name) : sym_addr(name); }

static int sysfs_write_str(const char *path, const char *val)
{
	struct file *file;
	loff_t pos = 0;
	ssize_t n;
	int rc;

	if (!k_filp_open || !k_kernel_write || !k_filp_close)
		return -ENOENT;
	file = k_filp_open(path, O_WRONLY, 0);
	if (IS_ERR(file))
		return PTR_ERR(file);
	n = k_kernel_write(file, val, strlen(val), &pos);
	rc = n < 0 ? (int)n : (n == (ssize_t)strlen(val) ? 0 : -EIO);
	k_filp_close(file, NULL);
	return rc;
}

static int parse_num(const char *s, unsigned long *out)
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
	while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r')
		s++;
	if (!seen || *s)
		return -EINVAL;
	*out = v;
	return 0;
}

static int apply_cmd(int cmd, unsigned long value)
{
	char val[32];
	const char *path;
	int rc, len;

	switch (cmd) {
	case CMD_MIN_AGE:
		path = PATH_MIN_AGE;
		len = snprintf(val, sizeof(val), "%lu\n", value);
		break;
	case CMD_AGGR:
		path = PATH_AGGR;
		len = snprintf(val, sizeof(val), "%lu\n", value);
		break;
	case CMD_ENABLED:
		path = PATH_ENABLED;
		len = snprintf(val, sizeof(val), "%s\n", value ? "Y" : "N");
		break;
	default:
		return -EINVAL;
	}
	if (len <= 0 || len >= (int)sizeof(val))
		return -EINVAL;
	rc = sysfs_write_str(path, val);
	{
		unsigned long flags;
		spin_lock_irqsave(&dm_lock, flags);
		last_cmd = cmd;
		last_value = value;
		last_rc = rc;
		spin_unlock_irqrestore(&dm_lock, flags);
	}
	if (!rc)
		atomic_long_inc(&writes_ok);
	else
		atomic_long_inc(&writes_fail);
	return rc;
}

static ssize_t d_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	struct dm_buf s;
	unsigned long flags;
	int lc;
	unsigned long lv;
	long lr;

	(void)f;
	s.p = s.b; s.end = s.b + sizeof(s.b) - 1; *s.p = 0;
	spin_lock_irqsave(&dm_lock, flags);
	lc = last_cmd; lv = last_value; lr = last_rc;
	spin_unlock_irqrestore(&dm_lock, flags);
	sb_s(&s, "damon_ctl writes_ok="); sb_d(&s, (long)atomic_long_read(&writes_ok));
	sb_s(&s, " writes_fail="); sb_d(&s, (long)atomic_long_read(&writes_fail));
	sb_s(&s, " last_cmd="); sb_d(&s, lc);
	sb_s(&s, " last_value="); sb_d(&s, (long)lv);
	sb_s(&s, " last_rc="); sb_d(&s, lr);
	sb_s(&s, "\npaths:\n ");
	sb_s(&s, PATH_MIN_AGE); sb_s(&s, "\n ");
	sb_s(&s, PATH_AGGR); sb_s(&s, "\n ");
	sb_s(&s, PATH_ENABLED);
	sb_s(&s, "\ncmds: min_age <us> | aggr <us> | enabled 1|0 | 0=reset\n");
	sb_s(&s, "resolved filp_open="); sb_h(&s, (unsigned long)k_filp_open);
	sb_s(&s, " kernel_write="); sb_h(&s, (unsigned long)k_kernel_write);
	sb_s(&s, " filp_close="); sb_h(&s, (unsigned long)k_filp_close);
	sb_s(&s, "\n");
	if (!k_srb) return -EIO;
	return k_srb(buf, len, off, s.b, (size_t)(s.p - s.b));
}

static int cmd_arg(const char *cmd, const char *prefix, unsigned long *out)
{
	size_t plen = strlen(prefix);
	if (strncmp(cmd, prefix, plen) != 0)
		return 0;
	if (cmd[plen] != ' ' && cmd[plen] != '\t')
		return 0;
	return parse_num(cmd + plen, out) == 0 ? 1 : -1;
}

static ssize_t d_write(struct file *f, const char __user *ubuf, size_t len, loff_t *pp)
{
	char tmp[128]; long n; unsigned long v; int m, rc;
	(void)f;
	if (!k_swb) return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0) return (ssize_t)len;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	while (n > 0 && (tmp[n - 1] == '\n' || tmp[n - 1] == '\r' || tmp[n - 1] == ' '))
		tmp[--n] = '\0';
	mutex_lock(&dm_mutex);
	if (tmp[0] == '0' && tmp[1] == '\0') {
		unsigned long flags;
		atomic_long_set(&writes_ok, 0);
		atomic_long_set(&writes_fail, 0);
		spin_lock_irqsave(&dm_lock, flags);
		last_cmd = CMD_NONE; last_value = 0; last_rc = 0;
		spin_unlock_irqrestore(&dm_lock, flags);
		mutex_unlock(&dm_mutex);
		return (ssize_t)len;
	}
	m = cmd_arg(tmp, "min_age", &v);
	if (m == -1) { mutex_unlock(&dm_mutex); return -EINVAL; }
	if (m == 1) {
		rc = apply_cmd(CMD_MIN_AGE, v);
		mutex_unlock(&dm_mutex);
		return rc ? rc : (ssize_t)len;
	}
	m = cmd_arg(tmp, "aggr", &v);
	if (m == -1) { mutex_unlock(&dm_mutex); return -EINVAL; }
	if (m == 1) {
		rc = apply_cmd(CMD_AGGR, v);
		mutex_unlock(&dm_mutex);
		return rc ? rc : (ssize_t)len;
	}
	m = cmd_arg(tmp, "enabled", &v);
	if (m == -1) { mutex_unlock(&dm_mutex); return -EINVAL; }
	if (m == 1) {
		rc = apply_cmd(CMD_ENABLED, v ? 1 : 0);
		mutex_unlock(&dm_mutex);
		return rc ? rc : (ssize_t)len;
	}
	mutex_unlock(&dm_mutex);
	return -EINVAL;
}

static const struct proc_ops d_pops = { .proc_read = d_read, .proc_write = d_write };

static int __init damonctl_init(void)
{
	proc_create_fn pcreate;
	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) { pr_err("damon_ctl: no kallsyms_lookup_name\n"); return -ENOENT; }
	k_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");
	k_filp_open = (filp_open_fn)kln("filp_open");
	k_kernel_write = (kernel_write_fn)kln("kernel_write");
	k_filp_close = (filp_close_fn)kln("filp_close");
	if (pcreate && k_srb)
		pde = pcreate("damon_ctl", 0644, NULL, &d_pops);
	pr_err("damon_ctl: ready proc=%d filp_open=%px kernel_write=%px filp_close=%px\n",
	       pde != NULL, (void *)k_filp_open, (void *)k_kernel_write, (void *)k_filp_close);
	return 0;
}

static void __exit damonctl_exit(void)
{
	if (pde && k_remove) k_remove(pde);
	pr_err("damon_ctl: exit\n");
}

module_init(damonctl_init);
module_exit(damonctl_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-003 DAMON_RECLAIM sysfs control via filp_open/kernel_write (BACKPORT-7.4)");
MODULE_AUTHOR("h2");
