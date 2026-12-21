// landlock_mod — F-008 mediation entry point for BACKPORT-7.4.
//
// 5.10 vendor has no Landlock. This module adds the runtime equivalent:
// kretprobes on security_file_open and selinux_file_open enforce a
// proc-configured path-prefix allowlist by overriding the function return
// value with -EACCES when enforcement is on, the current comm matches the
// configured target, the open originally succeeded and the resolved path
// matches no allowlist prefix. Enforcement is OFF at load (counter-only) and
// inert without a target comm, so merely loading it changes nothing.
//
// A plain kprobe post_handler at function entry sees the argument registers
// (x0 = struct file *), not the return value; a kretprobe entry_handler
// captures the file pointer and the return handler reads/overrides x0 after
// the function has returned. That is the only correct hook for this.
//
// Commands (write to /proc/landlock_mod):
//   allow <prefix>     add an allowed path prefix (boundary-aware: /a or /a/..)
//   target <comm>      comm prefix to enforce for (required)
//   enforce 1|0        enable/disable enforcement for the target comm
//   clear              reset policy + enforce off
//   0                  reset counters
//
// /proc/landlock_mod itself is always allowed for the target comm so that
// enforcement can be switched off from the same shell.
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
#include <linux/errno.h>
#include <linux/sched.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>

typedef unsigned long (*kallsyms_fn)(const char *);
typedef struct proc_dir_entry *(*proc_create_fn)(const char *, umode_t,
	struct proc_dir_entry *, const struct proc_ops *);
typedef void (*proc_remove_fn)(struct proc_dir_entry *);
typedef long (*srb_fn)(void __user *, size_t, loff_t *, const void *, size_t);
typedef long (*swb_fn)(void *, size_t, loff_t *, const void __user *, size_t);
typedef char *(*d_path_fn)(const struct path *, char *, int);

#define MAX_PREFIX 8
#define PREFIX_LEN 128
#define PATH_BUF 256
#define CTRL_PATH "/proc/landlock_mod"

static kallsyms_fn kln_fn;
static proc_remove_fn k_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *pde;
static d_path_fn k_d_path;

static atomic_long_t c_seen = ATOMIC_LONG_INIT(0);
static atomic_long_t c_allowed = ATOMIC_LONG_INIT(0);
static atomic_long_t c_denied = ATOMIC_LONG_INIT(0);
static atomic_long_t c_unresolved = ATOMIC_LONG_INIT(0);
static DEFINE_SPINLOCK(ll_lock);
static DEFINE_MUTEX(ll_mutex);
static char prefixes[MAX_PREFIX][PREFIX_LEN];
static int nprefix;
static int enforce;
static char pol_comm[TASK_COMM_LEN];
static int reg_sec, reg_sel;
static struct kretprobe krp_sec, krp_sel;

struct ll_buf { char *p; char *end; char b[1024]; };
static void sb_c(struct ll_buf *s, char c) { if (s->p < s->end) *s->p++ = c; *s->p = 0; }
static void sb_s(struct ll_buf *s, const char *t) { while (*t) sb_c(s, *t++); }
static void sb_d(struct ll_buf *s, long v)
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

static int ll_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	atomic_long_inc(&c_seen);
	*(unsigned long *)ri->data = (unsigned long)regs->regs[0];
	return 0;
}

static int ll_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct file *file;
	char buf[PATH_BUF];
	char *path;
	unsigned long flags;
	int en, i, matched = 0, n = 0;
	char comm[TASK_COMM_LEN];

	if ((long)regs->regs[0] != 0)
		return 0;		/* the hook itself failed: leave the error */
	spin_lock_irqsave(&ll_lock, flags);
	en = enforce;
	memcpy(comm, pol_comm, TASK_COMM_LEN);
	spin_unlock_irqrestore(&ll_lock, flags);
	if (!en || !comm[0])
		return 0;
	if (strncmp(current->comm, comm, strlen(comm)) != 0)
		return 0;
	file = (struct file *)(*(unsigned long *)ri->data);
	if (!file || !k_d_path || !current->fs)
		goto deny;
	path = k_d_path(&file->f_path, buf, sizeof(buf));
	if (IS_ERR(path))
		goto deny;
	if (!strcmp(path, CTRL_PATH)) {
		atomic_long_inc(&c_allowed);
		return 0;
	}
	spin_lock_irqsave(&ll_lock, flags);
	n = nprefix;
	for (i = 0; i < n && i < MAX_PREFIX; i++) {
		size_t plen = strnlen(prefixes[i], PREFIX_LEN);
		if (plen && !strncmp(path, prefixes[i], plen) &&
		    (path[plen] == '\0' || path[plen] == '/')) {
			matched = 1;
			break;
		}
	}
	spin_unlock_irqrestore(&ll_lock, flags);
	if (matched) {
		atomic_long_inc(&c_allowed);
		return 0;
	}
deny:
	regs->regs[0] = (unsigned long)(-EACCES);
	atomic_long_inc(&c_denied);
	return 0;
}

static int reg_one(struct kretprobe *krp, const char *sym)
{
	unsigned long a = kln(sym);
	if (!a) {
		pr_err("landlock_mod: %s unresolved\n", sym);
		atomic_long_inc(&c_unresolved);
		return 0;
	}
	memset(krp, 0, sizeof(*krp));
	krp->kp.addr = (kprobe_opcode_t *)a;
	krp->entry_handler = ll_entry;
	krp->handler = ll_ret;
	krp->data_size = sizeof(unsigned long);
	krp->maxactive = 128;
	if (register_kretprobe(krp)) {
		pr_err("landlock_mod: %s register failed\n", sym);
		atomic_long_inc(&c_unresolved);
		return 0;
	}
	return 1;
}

static ssize_t ll_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	struct ll_buf s;
	unsigned long flags;
	int en, i;
	char comm[TASK_COMM_LEN];

	(void)f;
	s.p = s.b; s.end = s.b + sizeof(s.b) - 1; *s.p = 0;
	spin_lock_irqsave(&ll_lock, flags);
	en = enforce;
	memcpy(comm, pol_comm, TASK_COMM_LEN);
	spin_unlock_irqrestore(&ll_lock, flags);
	sb_s(&s, "landlock_mod enforce="); sb_d(&s, en);
	sb_s(&s, " target="); sb_s(&s, comm[0] ? comm : "(none)");
	sb_s(&s, " seen="); sb_d(&s, (long)atomic_long_read(&c_seen));
	sb_s(&s, " allowed="); sb_d(&s, (long)atomic_long_read(&c_allowed));
	sb_s(&s, " denied="); sb_d(&s, (long)atomic_long_read(&c_denied));
	sb_s(&s, " unresolved="); sb_d(&s, (long)atomic_long_read(&c_unresolved));
	sb_s(&s, "\nhooks security="); sb_d(&s, reg_sec);
	sb_s(&s, " selinux="); sb_d(&s, reg_sel);
	sb_s(&s, " d_path="); sb_d(&s, (long)(unsigned long)k_d_path);
	sb_s(&s, " entry=kretprobe(ret=x0)\nallowlist:\n");
	spin_lock_irqsave(&ll_lock, flags);
	for (i = 0; i < nprefix && i < MAX_PREFIX; i++) {
		sb_s(&s, " "); sb_s(&s, prefixes[i]); sb_s(&s, "\n");
	}
	spin_unlock_irqrestore(&ll_lock, flags);
	sb_s(&s, "cmds: allow <prefix> | target <comm> | enforce 1|0 | clear | 0=reset\n");
	if (!k_srb) return -EIO;
	return k_srb(buf, len, off, s.b, (size_t)(s.p - s.b));
}

static ssize_t ll_write(struct file *f, const char __user *ubuf, size_t len, loff_t *pp)
{
	char tmp[192]; long n; const char *arg;
	unsigned long flags;
	(void)f;
	if (!k_swb) return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0) return (ssize_t)len;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	while (n > 0 && (tmp[n - 1] == '\n' || tmp[n - 1] == '\r' || tmp[n - 1] == ' '))
		tmp[--n] = '\0';
	mutex_lock(&ll_mutex);
	if (!strncmp(tmp, "allow ", 6)) {
		arg = tmp + 6;
		while (*arg == ' ')
			arg++;
		if (!*arg || strlen(arg) >= PREFIX_LEN) { mutex_unlock(&ll_mutex); return -EINVAL; }
		spin_lock_irqsave(&ll_lock, flags);
		if (nprefix >= MAX_PREFIX) {
			spin_unlock_irqrestore(&ll_lock, flags);
			mutex_unlock(&ll_mutex);
			return -ENOSPC;
		}
		memset(prefixes[nprefix], 0, PREFIX_LEN);
		strncpy(prefixes[nprefix], arg, PREFIX_LEN - 1);
		nprefix++;
		spin_unlock_irqrestore(&ll_lock, flags);
		mutex_unlock(&ll_mutex);
		return (ssize_t)len;
	}
	if (!strncmp(tmp, "target ", 7)) {
		char nc[TASK_COMM_LEN];
		arg = tmp + 7;
		while (*arg == ' ')
			arg++;
		if (!*arg || strlen(arg) >= TASK_COMM_LEN) { mutex_unlock(&ll_mutex); return -EINVAL; }
		memset(nc, 0, sizeof(nc));
		strncpy(nc, arg, TASK_COMM_LEN - 1);
		spin_lock_irqsave(&ll_lock, flags);
		memcpy(pol_comm, nc, TASK_COMM_LEN);
		spin_unlock_irqrestore(&ll_lock, flags);
		mutex_unlock(&ll_mutex);
		return (ssize_t)len;
	}
	if (!strncmp(tmp, "enforce", 7)) {
		const char *ev = tmp + 7;
		int v;
		while (*ev == ' ' || *ev == '\t')
			ev++;
		v = (*ev == '1') ? 1 : 0;
		spin_lock_irqsave(&ll_lock, flags);
		enforce = v;
		spin_unlock_irqrestore(&ll_lock, flags);
		mutex_unlock(&ll_mutex);
		return (ssize_t)len;
	}
	if (!strcmp(tmp, "clear")) {
		spin_lock_irqsave(&ll_lock, flags);
		nprefix = 0;
		enforce = 0;
		memset(pol_comm, 0, sizeof(pol_comm));
		memset(prefixes, 0, sizeof(prefixes));
		spin_unlock_irqrestore(&ll_lock, flags);
		mutex_unlock(&ll_mutex);
		return (ssize_t)len;
	}
	if (!strcmp(tmp, "0")) {
		atomic_long_set(&c_seen, 0);
		atomic_long_set(&c_allowed, 0);
		atomic_long_set(&c_denied, 0);
		mutex_unlock(&ll_mutex);
		return (ssize_t)len;
	}
	mutex_unlock(&ll_mutex);
	return -EINVAL;
}

static const struct proc_ops ll_pops = { .proc_read = ll_read, .proc_write = ll_write };

static int __init ll_init(void)
{
	proc_create_fn pcreate;
	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) { pr_err("landlock_mod: no kallsyms_lookup_name\n"); return -ENOENT; }
	k_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");
	k_d_path = (d_path_fn)kln("d_path");
	reg_sec = reg_one(&krp_sec, "security_file_open");
	reg_sel = reg_one(&krp_sel, "selinux_file_open");
	if (pcreate && k_srb)
		pde = pcreate("landlock_mod", 0644, NULL, &ll_pops);
	pr_err("landlock_mod: ready hooks security=%d selinux=%d d_path=%px enforce=0\n",
	       reg_sec, reg_sel, (void *)k_d_path);
	return 0;
}

static void __exit ll_exit(void)
{
	unsigned long flags;
	spin_lock_irqsave(&ll_lock, flags);
	enforce = 0;
	spin_unlock_irqrestore(&ll_lock, flags);
	if (reg_sec) unregister_kretprobe(&krp_sec);
	if (reg_sel) unregister_kretprobe(&krp_sel);
	if (pde && k_remove) k_remove(pde);
	pr_err("landlock_mod: exit\n");
}

module_init(ll_init);
module_exit(ll_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-008 path allowlist mediation via LSM kretprobes (BACKPORT-7.4 deep entry)");
MODULE_AUTHOR("h2");
