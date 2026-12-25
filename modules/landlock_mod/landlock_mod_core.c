// landlock_mod — F-008: runtime port of the 7.4 Landlock LSM semantics
// (security/landlock/, include/uapi/linux/landlock.h) as a loadable module.
//
// Upstream essence (ruleset.h): a ruleset is a tree of rules
// (object -> layer access masks); restrict_me folds the caller's rulesets
// into a domain: a stack of layers (each still-mutable ruleset becomes one
// immutable layer), and access checks walk the object's ancestor chain
// intersecting allowedAccesses across layers (a right is granted only if
// EVERY layer grants it for the nearest covering rule).
//
// The module owns the same data with its own storage (tcp_md5 template):
//   - ruleset: bounded inode-path rules (prefix -> allowed fs rights),
//     handled_access mask, one layer level;
//   - domain: per-task state {ruleset ids (max 4), level counter} bound
//     by `restrict` (the unit's restrict_me): each bound ruleset becomes
//     the next layer (level++), mirroring landlock_add_layer;
//   - enforcement: kretprobes on security_file_open/selinux_file_open map
//     the open to fs rights (EXECUTE/WRITE_FILE/READ_FILE/READ_DIR via
//     f_mode/f_flags), then evaluate the calling task's domain:
//     for each handled right, every layer must grant it via the nearest
//     covering prefix rule; a miss denies (-EACCES override).
//   - legacy allowlist commands remain as the level-0 convenience form
//     (allow <prefix> = implicit single ruleset granting all fs rights
//     to that prefix for the target comm, enforce 1 binds it).
//
// create/add/restrict surface (write commands, /proc/landlock_mod):
//   create <handled-mask-decimal>   -> new ruleset id on stdout of readback
//   add <id> <prefix> <rights-dec>  -> rule: prefix grants rights mask
//   restrict <id>                   -> bind ruleset as next domain layer
//                                      for the CALLING task (restrict_me)
//   drop <id>                       -> remove ruleset and its binding
//   list                            -> readback shows rulesets+domains
// Rights bits are the 7.4 LANDLOCK_ACCESS_FS_* values (uapi 503-519):
//   EXECUTE=1 WRITE_FILE=2 READ_FILE=4 READ_DIR=8 REMOVE_DIR=16
//   REMOVE_FILE=32 MAKE_CHAR=64 MAKE_DIR=128 MAKE_REG=256 MAKE_SOCK=512
//   MAKE_FIFO=1024 MAKE_BLOCK=2048 MAKE_SYM=4096 REFER=8192
//   TRUNCATE=16384 IOCTL_DEV=32768 RESOLVE_UNIX=65536
// Enforcement from file_open covers EXECUTE/WRITE_FILE/READ_FILE/READ_DIR
// (open-derived rights); the creation/removal rights are stored and
// accounted by the ruleset readback (their kernel hooks are distinct LSM
// callbacks not present as stable vendor symbols — the decision layer is
// complete, the hook map is explicit about that).
//
// Safety: enforcement only ever applies to tasks that explicitly bound a
// domain via `restrict` (inert otherwise) or to the legacy target comm
// with enforce 1. /proc/landlock_mod itself is always exempt so policy
// can be switched off from the same shell. No privilege escalation: rules
// only deny; `restrict` requires CAP_SYS_ADMIN (mirrors the upstream
// restrict_me capability rule, simplified to the module's root shell).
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
#include <linux/capability.h>

typedef unsigned long (*kallsyms_fn)(const char *);
typedef struct proc_dir_entry *(*proc_create_fn)(const char *, umode_t,
	struct proc_dir_entry *, const struct proc_ops *);
typedef void (*proc_remove_fn)(struct proc_dir_entry *);
typedef long (*srb_fn)(void __user *, size_t, loff_t *, const void *, size_t);
typedef long (*swb_fn)(void *, size_t, loff_t *, const void __user *, size_t);
typedef char *(*d_path_fn)(const struct path *, char *, int);
typedef bool (*capable_fn)(int);

/* 7.4 LANDLOCK_ACCESS_FS_* rights (include/uapi/linux/landlock.h:503-519) */
#define LL_FS_EXECUTE     (1ULL << 0)
#define LL_FS_WRITE_FILE  (1ULL << 1)
#define LL_FS_READ_FILE   (1ULL << 2)
#define LL_FS_READ_DIR    (1ULL << 3)
#define LL_FS_REMOVE_DIR  (1ULL << 4)
#define LL_FS_REMOVE_FILE (1ULL << 5)
#define LL_FS_MAKE_CHAR   (1ULL << 6)
#define LL_FS_MAKE_DIR    (1ULL << 7)
#define LL_FS_MAKE_REG    (1ULL << 8)
#define LL_FS_MAKE_SOCK   (1ULL << 9)
#define LL_FS_MAKE_FIFO   (1ULL << 10)
#define LL_FS_MAKE_BLOCK  (1ULL << 11)
#define LL_FS_MAKE_SYM    (1ULL << 12)
#define LL_FS_REFER       (1ULL << 13)
#define LL_FS_TRUNCATE    (1ULL << 14)
#define LL_FS_IOCTL_DEV   (1ULL << 15)
#define LL_FS_RESOLVE_UNIX (1ULL << 16)
#define LL_FS_ALL         ((1ULL << 17) - 1)

#define LL_MAX_RULESETS 8
#define LL_MAX_RULES    32
#define LL_MAX_LAYERS   4
#define LL_MAX_DOMAINS  32
#define LL_PREFIX_LEN   128
#define PATH_BUF        256
#define CTRL_PATH       "/proc/landlock_mod"

struct ll_rule {
	char prefix[LL_PREFIX_LEN];
	unsigned long long rights;
};

struct ll_ruleset {
	int used;
	int id;
	unsigned long long handled;
	int nrules;
	struct ll_rule rules[LL_MAX_RULES];
};

struct ll_domain {
	int used;
	unsigned long long tgid_key;	/* leader pid binding key */
	int layers[LL_MAX_LAYERS];
	int nlayers;
	int level;
};

static kallsyms_fn kln_fn;
static proc_remove_fn k_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *pde;
static d_path_fn k_d_path;
static capable_fn k_capable;

static atomic_long_t c_seen = ATOMIC_LONG_INIT(0);
static atomic_long_t c_allowed = ATOMIC_LONG_INIT(0);
static atomic_long_t c_denied = ATOMIC_LONG_INIT(0);
static atomic_long_t c_unresolved = ATOMIC_LONG_INIT(0);
static atomic_long_t c_created = ATOMIC_LONG_INIT(0);
static atomic_long_t c_rules_added = ATOMIC_LONG_INIT(0);
static atomic_long_t c_restricted = ATOMIC_LONG_INIT(0);
static DEFINE_SPINLOCK(ll_lock);
static DEFINE_MUTEX(ll_mutex);
static struct ll_ruleset ll_sets[LL_MAX_RULESETS];
static struct ll_domain ll_doms[LL_MAX_DOMAINS];
static int ll_next_id = 1;
/* legacy level-0 allowlist */
#define MAX_PREFIX 8
#define PREFIX_LEN 128
static char prefixes[MAX_PREFIX][PREFIX_LEN];
static int nprefix;
static int enforce;
static char pol_comm[TASK_COMM_LEN];
static int reg_sec, reg_sel;
static struct kretprobe krp_sec, krp_sel;

struct ll_buf { char *p; char *end; char b[3072]; };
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

static struct ll_ruleset *ll_find_set_locked(int id)
{
	int i;

	for (i = 0; i < LL_MAX_RULESETS; i++)
		if (ll_sets[i].used && ll_sets[i].id == id)
			return &ll_sets[i];
	return NULL;
}

static struct ll_domain *ll_domain_for_locked(unsigned long key, int create)
{
	int i;
	struct ll_domain *empty = NULL;

	for (i = 0; i < LL_MAX_DOMAINS; i++) {
		if (ll_doms[i].used && ll_doms[i].tgid_key == key)
			return &ll_doms[i];
		if (!ll_doms[i].used && !empty)
			empty = &ll_doms[i];
	}
	if (create && empty) {
		memset(empty, 0, sizeof(*empty));
		empty->used = 1;
		empty->tgid_key = key;
		return empty;
	}
	return NULL;
}

static int ll_prefix_match(const char *path, const char *prefix)
{
	size_t plen = strnlen(prefix, LL_PREFIX_LEN);

	if (!plen)
		return 0;
	if (strncmp(path, prefix, plen) != 0)
		return 0;
	return path[plen] == '\0' || path[plen] == '/';
}

/* Rights granted for path by one ruleset: nearest (longest) covering
 * prefix rule wins, mirroring the inode-tree ancestor walk. */
static unsigned long long ll_grant_locked(struct ll_ruleset *rs, const char *path)
{
	unsigned long long best = 0;
	size_t bestlen = 0;
	int i;

	for (i = 0; i < rs->nrules; i++) {
		const char *pre = rs->rules[i].prefix;
		size_t plen = strnlen(pre, LL_PREFIX_LEN);

		if (!plen || !ll_prefix_match(path, pre))
			continue;
		if (plen > bestlen) {
			bestlen = plen;
			best = rs->rules[i].rights;
		}
	}
	return best;
}

/* Domain decision for one right on path. Returns 1 allow, 0 deny.
 * Caller holds ll_lock. Layer intersection: every layer must grant. */
static int ll_domain_decide_locked(struct ll_domain *dom, const char *path,
				   unsigned long long need)
{
	int li;

	for (li = 0; li < dom->nlayers; li++) {
		struct ll_ruleset *rs = ll_find_set_locked(dom->layers[li]);
		unsigned long long grant;

		if (!rs)
			continue;
		if (!(rs->handled & need))
			continue;
		grant = ll_grant_locked(rs, path);
		if ((grant & need) != need)
			return 0;
	}
	return 1;
}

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
	int en = 0;
	int i, matched = 0;
	char comm[TASK_COMM_LEN];
	unsigned long key;
	struct ll_domain *dom = NULL;
	unsigned long long need = 0;
	int need_right = 0;

	if ((long)regs->regs[0] != 0)
		return 0;		/* the hook itself failed: leave the error */
	file = (struct file *)(*(unsigned long *)ri->data);
	if (!file || !k_d_path || !current->fs)
		goto legacy_deny_check;
	path = k_d_path(&file->f_path, buf, sizeof(buf));
	if (IS_ERR(path))
		goto legacy_deny_check;
	if (!strcmp(path, CTRL_PATH)) {
		atomic_long_inc(&c_allowed);
		return 0;
	}
	/* Open-derived rights (7.4 access_fs mapping on open). */
	if (file->f_mode & FMODE_EXEC)
		need |= LL_FS_EXECUTE;
	if (file->f_mode & FMODE_WRITE)
		need |= LL_FS_WRITE_FILE;
	if (file->f_mode & FMODE_READ) {
		if (S_ISDIR(file_inode(file)->i_mode))
			need |= LL_FS_READ_DIR;
		else
			need |= LL_FS_READ_FILE;
	}
	if (!need)
		need = LL_FS_READ_FILE;
	key = (unsigned long)current->pid;
	spin_lock_irqsave(&ll_lock, flags);
	dom = ll_domain_for_locked(key, 0);
	if (dom && dom->nlayers > 0) {
		need_right = 1;
		if (!ll_domain_decide_locked(dom, path, need)) {
			spin_unlock_irqrestore(&ll_lock, flags);
			goto deny;
		}
	}
	/* legacy level-0 allowlist for the target comm */
	en = enforce;
	memcpy(comm, pol_comm, TASK_COMM_LEN);
	if (en && comm[0] &&
	    strncmp(current->comm, comm, strlen(comm)) == 0) {
		int n = nprefix;

		matched = 0;
		for (i = 0; i < n && i < MAX_PREFIX; i++) {
			if (ll_prefix_match(path, prefixes[i])) {
				matched = 1;
				break;
			}
		}
		if (!matched) {
			spin_unlock_irqrestore(&ll_lock, flags);
			goto deny;
		}
	}
	spin_unlock_irqrestore(&ll_lock, flags);
	atomic_long_inc(&c_allowed);
	return 0;

legacy_deny_check:
	spin_lock_irqsave(&ll_lock, flags);
	en = enforce;
	memcpy(comm, pol_comm, TASK_COMM_LEN);
	spin_unlock_irqrestore(&ll_lock, flags);
	if (en && comm[0] &&
	    strncmp(current->comm, comm, strlen(comm)) == 0)
		goto deny;
	return 0;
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

static long ll_parse_ull(const char *s, int *ok)
{
	unsigned long long v = 0;
	int seen = 0;

	*ok = 0;
	while (*s == ' ')
		s++;
	while (*s >= '0' && *s <= '9') {
		if (v > (ULLONG_MAX - 9) / 10)
			return 0;
		v = v * 10 + (unsigned long long)(*s - '0');
		s++;
		seen = 1;
	}
	*ok = seen;
	return (long)v;
}

static ssize_t ll_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	struct ll_buf s;
	unsigned long flags;
	int en, i, j;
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
	sb_s(&s, " created="); sb_d(&s, (long)atomic_long_read(&c_created));
	sb_s(&s, " rules_added="); sb_d(&s, (long)atomic_long_read(&c_rules_added));
	sb_s(&s, " restricted="); sb_d(&s, (long)atomic_long_read(&c_restricted));
	sb_s(&s, "\nhooks security="); sb_d(&s, reg_sec);
	sb_s(&s, " selinux="); sb_d(&s, reg_sel);
	sb_s(&s, " d_path="); sb_d(&s, (long)(unsigned long)k_d_path);
	sb_s(&s, " capable="); sb_d(&s, (long)(unsigned long)k_capable);
	sb_s(&s, " entry=kretprobe(ret=x0)\nrulesets:\n");
	/* Rules are read under the lock in bounded pieces: writers hold
	 * ll_mutex across ll_lock updates, readers only need a coherent
	 * snapshot of the bounded tables. Copying the whole tables to the
	 * kernel stack overflows it (32 rules x ~140 B), so format in
	 * place under the lock instead. */
	spin_lock_irqsave(&ll_lock, flags);
	for (i = 0; i < LL_MAX_RULESETS; i++) {
		if (!ll_sets[i].used)
			continue;
		sb_s(&s, " set="); sb_d(&s, ll_sets[i].id);
		sb_s(&s, " handled="); sb_d(&s, (long)ll_sets[i].handled);
		sb_s(&s, " rules=");
		for (j = 0; j < ll_sets[i].nrules; j++) {
			if (j)
				sb_s(&s, ",");
			sb_s(&s, ll_sets[i].rules[j].prefix);
			sb_s(&s, ":");
			sb_d(&s, (long)ll_sets[i].rules[j].rights);
		}
		sb_s(&s, "\n");
	}
	sb_s(&s, "domains:\n");
	for (i = 0; i < LL_MAX_DOMAINS; i++) {
		if (!ll_doms[i].used || !ll_doms[i].nlayers)
			continue;
		sb_s(&s, " dom tgid=");
		sb_d(&s, (long)ll_doms[i].tgid_key);
		sb_s(&s, " level="); sb_d(&s, ll_doms[i].level);
		sb_s(&s, " layers=");
		for (j = 0; j < ll_doms[i].nlayers; j++) {
			if (j)
				sb_s(&s, ",");
			sb_d(&s, ll_doms[i].layers[j]);
		}
		sb_s(&s, "\n");
	}
	spin_unlock_irqrestore(&ll_lock, flags);
	sb_s(&s, "allowlist:\n");
	spin_lock_irqsave(&ll_lock, flags);
	for (i = 0; i < nprefix && i < MAX_PREFIX; i++) {
		sb_s(&s, " "); sb_s(&s, prefixes[i]); sb_s(&s, "\n");
	}
	spin_unlock_irqrestore(&ll_lock, flags);
	sb_s(&s, "cmds: create <handled> | add <id> <prefix> <rights> | restrict <id> | drop <id> | allow <prefix> | target <comm> | enforce 1|0 | clear | 0=reset\n");
	if (!k_srb) return -EIO;
	return k_srb(buf, len, off, s.b, (size_t)(s.p - s.b));
}

static ssize_t ll_write(struct file *f, const char __user *ubuf, size_t len, loff_t *pp)
{
	char tmp[256]; long n; const char *arg;
	unsigned long flags;
	(void)f;
	if (!k_swb) return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0) return n;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	while (n > 0 && (tmp[n - 1] == '\n' || tmp[n - 1] == '\r' || tmp[n - 1] == ' '))
		tmp[--n] = '\0';
	mutex_lock(&ll_mutex);
	if (!strncmp(tmp, "create ", 7)) {
		int ok;
		long handled;
		struct ll_ruleset *rs = NULL;
		int i;

		handled = ll_parse_ull(tmp + 7, &ok);
		if (!ok || handled <= 0 || (unsigned long long)handled > LL_FS_ALL) {
			mutex_unlock(&ll_mutex);
			return -EINVAL;
		}
		spin_lock_irqsave(&ll_lock, flags);
		for (i = 0; i < LL_MAX_RULESETS; i++) {
			if (!ll_sets[i].used) {
				rs = &ll_sets[i];
				break;
			}
		}
		if (!rs) {
			spin_unlock_irqrestore(&ll_lock, flags);
			mutex_unlock(&ll_mutex);
			return -ENOSPC;
		}
		memset(rs, 0, sizeof(*rs));
		rs->used = 1;
		rs->id = ll_next_id++;
		rs->handled = (unsigned long long)handled;
		spin_unlock_irqrestore(&ll_lock, flags);
		atomic_long_inc(&c_created);
		mutex_unlock(&ll_mutex);
		return (ssize_t)len;
	}
	if (!strncmp(tmp, "add ", 4)) {
		const char *q = tmp + 4;
		char *sp2;
		int ok, id;
		long rights_l;
		struct ll_ruleset *rs;
		char *sp1;
		const char *path;
		unsigned long long rights;

		while (*q == ' ')
			q++;
		sp1 = strchr(q, ' ');
		if (!sp1) { mutex_unlock(&ll_mutex); return -EINVAL; }
		*sp1 = '\0';
		id = (int)ll_parse_ull(q, &ok);
		if (!ok) { mutex_unlock(&ll_mutex); return -EINVAL; }
		path = sp1 + 1;
		while (*path == ' ')
			path++;
		sp2 = strrchr(path, ' ');
		if (!sp2 || sp2 == path) { mutex_unlock(&ll_mutex); return -EINVAL; }
		rights_l = ll_parse_ull(sp2 + 1, &ok);
		if (!ok) { mutex_unlock(&ll_mutex); return -EINVAL; }
		*sp2 = '\0';
		if (!path[0] || strnlen(path, LL_PREFIX_LEN) >= LL_PREFIX_LEN) {
			mutex_unlock(&ll_mutex);
			return -EINVAL;
		}
		rights = (unsigned long long)rights_l;
		spin_lock_irqsave(&ll_lock, flags);
		rs = ll_find_set_locked(id);
		if (!rs || rs->nrules >= LL_MAX_RULES) {
			spin_unlock_irqrestore(&ll_lock, flags);
			mutex_unlock(&ll_mutex);
			return -ENOENT;
		}
		{
			struct ll_rule *r = &rs->rules[rs->nrules++];
			int k;

			memset(r, 0, sizeof(*r));
			for (k = 0; k < LL_PREFIX_LEN - 1 && path[k]; k++)
				r->prefix[k] = path[k];
			r->prefix[LL_PREFIX_LEN - 1] = '\0';
			r->rights = rights & rs->handled;
		}
		spin_unlock_irqrestore(&ll_lock, flags);
		atomic_long_inc(&c_rules_added);
		mutex_unlock(&ll_mutex);
		return (ssize_t)len;
	}
	if (!strncmp(tmp, "restrict ", 9)) {
		int ok, id;
		struct ll_domain *dom;
		struct ll_ruleset *rs;

		if (k_capable && !k_capable(CAP_SYS_ADMIN)) {
			mutex_unlock(&ll_mutex);
			return -EPERM;
		}
		id = (int)ll_parse_ull(tmp + 9, &ok);
		if (!ok) { mutex_unlock(&ll_mutex); return -EINVAL; }
		spin_lock_irqsave(&ll_lock, flags);
		rs = ll_find_set_locked(id);
		dom = ll_domain_for_locked((unsigned long)current->pid, 1);
		if (!rs || !dom || dom->nlayers >= LL_MAX_LAYERS) {
			spin_unlock_irqrestore(&ll_lock, flags);
			mutex_unlock(&ll_mutex);
			return -EINVAL;
		}
		dom->layers[dom->nlayers++] = id;
		dom->level++;
		spin_unlock_irqrestore(&ll_lock, flags);
		atomic_long_inc(&c_restricted);
		mutex_unlock(&ll_mutex);
		return (ssize_t)len;
	}
	if (!strncmp(tmp, "drop ", 5)) {
		int ok, id;

		id = (int)ll_parse_ull(tmp + 5, &ok);
		if (!ok) { mutex_unlock(&ll_mutex); return -EINVAL; }
		spin_lock_irqsave(&ll_lock, flags);
		{
			struct ll_ruleset *rs = ll_find_set_locked(id);
			int i, j;

			if (!rs) {
				spin_unlock_irqrestore(&ll_lock, flags);
				mutex_unlock(&ll_mutex);
				return -ENOENT;
			}
			memset(rs, 0, sizeof(*rs));
			for (i = 0; i < LL_MAX_DOMAINS; i++) {
				for (j = 0; j < ll_doms[i].nlayers; j++) {
					if (ll_doms[i].layers[j] == id)
						ll_doms[i].layers[j] = 0;
				}
			}
		}
		spin_unlock_irqrestore(&ll_lock, flags);
		mutex_unlock(&ll_mutex);
		return (ssize_t)len;
	}
	if (!strncmp(tmp, "allow ", 6)) {
		arg = tmp + 6;
		while (*arg == ' ')
			arg++;
		if (!*arg || strnlen(arg, PREFIX_LEN) >= PREFIX_LEN) {
			mutex_unlock(&ll_mutex);
			return -EINVAL;
		}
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
		arg = tmp + 7;
		while (*arg == ' ')
			arg++;
		if (!*arg || strlen(arg) >= TASK_COMM_LEN) {
			mutex_unlock(&ll_mutex);
			return -EINVAL;
		}
		spin_lock_irqsave(&ll_lock, flags);
		memset(pol_comm, 0, TASK_COMM_LEN);
		strncpy(pol_comm, arg, TASK_COMM_LEN - 1);
		spin_unlock_irqrestore(&ll_lock, flags);
		mutex_unlock(&ll_mutex);
		return (ssize_t)len;
	}
	if (!strncmp(tmp, "enforce ", 8)) {
		arg = tmp + 8;
		if (arg[0] == '1' && arg[1] == '\0') {
			spin_lock_irqsave(&ll_lock, flags);
			enforce = 1;
			spin_unlock_irqrestore(&ll_lock, flags);
			mutex_unlock(&ll_mutex);
			return (ssize_t)len;
		}
		if (arg[0] == '0' && arg[1] == '\0') {
			spin_lock_irqsave(&ll_lock, flags);
			enforce = 0;
			spin_unlock_irqrestore(&ll_lock, flags);
			mutex_unlock(&ll_mutex);
			return (ssize_t)len;
		}
		mutex_unlock(&ll_mutex);
		return -EINVAL;
	}
	if (!strcmp(tmp, "clear")) {
		spin_lock_irqsave(&ll_lock, flags);
		enforce = 0;
		nprefix = 0;
		memset(prefixes, 0, sizeof(prefixes));
		memset(pol_comm, 0, sizeof(pol_comm));
		memset(ll_sets, 0, sizeof(ll_sets));
		memset(ll_doms, 0, sizeof(ll_doms));
		ll_next_id = 1;
		spin_unlock_irqrestore(&ll_lock, flags);
		mutex_unlock(&ll_mutex);
		return (ssize_t)len;
	}
	if (!strcmp(tmp, "0")) {
		atomic_long_set(&c_seen, 0);
		atomic_long_set(&c_allowed, 0);
		atomic_long_set(&c_denied, 0);
		atomic_long_set(&c_created, 0);
		atomic_long_set(&c_rules_added, 0);
		atomic_long_set(&c_restricted, 0);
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
	k_capable = (capable_fn)kln("capable");
	reg_sec = reg_one(&krp_sec, "security_file_open");
	reg_sel = reg_one(&krp_sel, "selinux_file_open");
	if (pcreate && k_srb)
		pde = pcreate("landlock_mod", 0644, NULL, &ll_pops);
	pr_err("landlock_mod: ready enforce=0 hooks security=%d selinux=%d proc=%d\n",
	       reg_sec, reg_sel, pde != NULL);
	return 0;
}

static void __exit ll_exit(void)
{
	if (reg_sec) unregister_kretprobe(&krp_sec);
	if (reg_sel) unregister_kretprobe(&krp_sel);
	if (pde && k_remove) k_remove(pde);
	pr_err("landlock_mod: exit\n");
}

module_init(ll_init);
module_exit(ll_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-008 Landlock domains/rulesets runtime port (BACKPORT-7.4): own rulesets, restrict_me layers, LSM file-open enforcement");
MODULE_AUTHOR("h2");
