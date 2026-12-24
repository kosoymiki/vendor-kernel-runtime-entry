// sched_policy — F-006 deep entry point for BACKPORT-7.4 (sched_ext).
//
// 7.4 mechanism (kernel/sched/ext/internal.h:392, struct sched_ext_ops):
// a BPF scheduler implements policy by filling an ops table —
//   select_cpu(p, prev_cpu, wake_flags) -> cpu   (placement decision)
//   enqueue(p, enq_flags)                       (task ready to run)
//   dequeue(p, deq_flags)                       (task leaving the DSQs)
//   dispatch(cpu, prev)                         (cpu local DSQ empty)
//   init/exit                                   (lifecycle)
// The ext core owns the DSQs; the ops are pure decisions.
//
// Vendor 5.10 has no sched_ext and no DSQs. The module therefore ports
// the DECISION layer with its own storage (the tcp_md5 template) and
// projects decisions onto the reachable vendor entry points:
//   - select_cpu: kprobe on select_task_rq(p=x0, ...) — records the
//     decision context (task comm, prev cpu arg, per-rule cpu hint).
//     The hint is a decision record only: the module never moves tasks
//     (no DSQ exists to move them into), and the counter makes that
//     explicit instead of pretending to place tasks.
//   - enqueue: kprobe on wake_up_new_task(p=x0) — counts enqueues and,
//     for comm-matching tasks, hands the task to the workqueue which
//     applies the rule's nice value via set_user_nice (the dispatch
//     consequence of the decision, in sleepable context only).
//   - dispatch: kprobe on finish_task_switch(prev=x0) — counts
//     dispatches (context switches away) and applies the same rule to
//     the outgoing task, matching the pre-1.1 behaviour.
// Rules are comm-prefix -> {nice, cpu_hint} entries set from /proc.
// With no rule matching, handlers only count: loading the module
// changes no scheduling behaviour. set_user_nice is applied by the
// workqueue only — never from a handler running under the rq lock
// (schedule_work under rq_lock self-deadlocks in task_rq_lock).
//
// Vendor ABI (kernel/sched/core.c):
//   select_task_rq(p, cpu, sd_flags, wake_flags)  -- line 2558
//   wake_up_new_task(p)                            -- line 3593
//   finish_task_switch(prev)                       -- x0, rq lock held
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include <linux/atomic.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/workqueue.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/string.h>

typedef unsigned long (*kallsyms_fn)(const char *);
typedef struct proc_dir_entry *(*proc_create_fn)(const char *, umode_t,
	struct proc_dir_entry *, const struct proc_ops *);
typedef void (*proc_remove_fn)(struct proc_dir_entry *);
typedef long (*srb_fn)(void __user *, size_t, loff_t *, const void *, size_t);
typedef long (*swb_fn)(void *, size_t, loff_t *, const void __user *, size_t);
typedef void (*set_user_nice_fn)(struct task_struct *, long);

#define SP_RING 16
#define SP_POLL (HZ / 50)	/* 20 ms self-rearm while enabled */
#define SP_MAX_RULES 8
#define SP_CPU_ANY -1

struct sp_rule {
	char comm[TASK_COMM_LEN];
	long nice;
	int cpu_hint;
};

static kallsyms_fn kln_fn;
static proc_remove_fn k_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *pde;
static set_user_nice_fn k_set_user_nice;

static atomic_long_t c_select = ATOMIC_LONG_INIT(0);
static atomic_long_t c_enqueue = ATOMIC_LONG_INIT(0);
static atomic_long_t c_dispatch = ATOMIC_LONG_INIT(0);
static atomic_long_t c_seen = ATOMIC_LONG_INIT(0);
static atomic_long_t c_applies = ATOMIC_LONG_INIT(0);
static atomic_long_t c_unresolved = ATOMIC_LONG_INIT(0);
static atomic_long_t c_dropped = ATOMIC_LONG_INIT(0);

/* Rule snapshot + pending ring are protected by pol_lock (irqsave). */
static DEFINE_SPINLOCK(pol_lock);
static DEFINE_MUTEX(pol_mutex);
static struct sp_rule sp_rules[SP_MAX_RULES];
static int sp_nr_rules;
static int pol_enabled;
static struct task_struct *sp_ring[SP_RING];
static unsigned int sp_head, sp_tail, sp_count;
static int reg_finish, reg_select, reg_wake;
static struct kprobe kp_finish, kp_select, kp_wake;
static struct delayed_work sp_dwork;

struct sp_buf { char *p; char *end; char b[1024]; };
static void sb_c(struct sp_buf *s, char c) { if (s->p < s->end) *s->p++ = c; *s->p = 0; }
static void sb_s(struct sp_buf *s, const char *t) { while (*t) sb_c(s, *t++); }
static void sb_h(struct sp_buf *s, unsigned long v)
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
static void sb_d(struct sp_buf *s, long v)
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

/* First matching rule for comm, or NULL. Caller holds pol_lock. */
static const struct sp_rule *sp_match_locked(const char *comm)
{
	int i;

	for (i = 0; i < sp_nr_rules; i++) {
		const char *rc = sp_rules[i].comm;

		if (rc[0] && strncmp(comm, rc, strlen(rc)) == 0)
			return &sp_rules[i];
	}
	return NULL;
}

static void sp_work_fn(struct work_struct *w)
{
	int more;
	unsigned long flags;

	(void)w;
	for (;;) {
		struct task_struct *t;
		int en;
		long nice;
		int found = 0;
		int i;

		spin_lock_irqsave(&pol_lock, flags);
		t = NULL;
		if (sp_count) {
			t = sp_ring[sp_tail];
			sp_tail = (sp_tail + 1) % SP_RING;
			sp_count--;
		}
		en = pol_enabled;
		spin_unlock_irqrestore(&pol_lock, flags);
		if (!t)
			break;
		if (en && k_set_user_nice) {
			/* Re-resolve the rule at apply time so an "off"
			 * between enqueue and work never applies. */
			spin_lock_irqsave(&pol_lock, flags);
			for (i = 0; i < sp_nr_rules; i++) {
				if (sp_rules[i].comm[0] &&
				    strncmp(t->comm, sp_rules[i].comm,
					    strlen(sp_rules[i].comm)) == 0) {
					nice = sp_rules[i].nice;
					found = 1;
					break;
				}
			}
			spin_unlock_irqrestore(&pol_lock, flags);
			if (found) {
				k_set_user_nice(t, nice);
				atomic_long_inc(&c_applies);
			}
		}
		put_task_struct(t);
	}
	/* Re-arm from process context. The kprobe handlers never queue work:
	 * calling schedule_work() under the rq lock deadlocks in wake_up_worker
	 * -> try_to_wake_up -> task_rq_lock(same rq). */
	spin_lock_irqsave(&pol_lock, flags);
	more = pol_enabled || sp_count;
	spin_unlock_irqrestore(&pol_lock, flags);
	if (more)
		schedule_delayed_work(&sp_dwork, SP_POLL);
}

static void sp_offer(struct task_struct *t)
{
	unsigned long flags;

	spin_lock_irqsave(&pol_lock, flags);
	if (sp_count < SP_RING) {
		get_task_struct(t);
		sp_ring[sp_head] = t;
		sp_head = (sp_head + 1) % SP_RING;
		sp_count++;
	} else {
		atomic_long_inc(&c_dropped);
	}
	spin_unlock_irqrestore(&pol_lock, flags);
}

/* ops.select_cpu decision record: select_task_rq(p=x0, cpu=x1, ...).
 * The cpu hint is recorded as a decision only (see header). */
static int h_select(struct kprobe *p, struct pt_regs *r)
{
	struct task_struct *t = (struct task_struct *)(unsigned long)r->regs[0];
	unsigned long flags;
	const struct sp_rule *rule = NULL;

	(void)p;
	atomic_long_inc(&c_select);
	if (!t || !pol_enabled)
		return 0;
	spin_lock_irqsave(&pol_lock, flags);
	if (pol_enabled)
		rule = sp_match_locked(t->comm);
	spin_unlock_irqrestore(&pol_lock, flags);
	if (rule && rule->cpu_hint != SP_CPU_ANY)
		sp_offer(t);
	return 0;
}

/* ops.enqueue decision: wake_up_new_task(p=x0). */
static int h_wake(struct kprobe *p, struct pt_regs *r)
{
	struct task_struct *t = (struct task_struct *)(unsigned long)r->regs[0];
	unsigned long flags;
	const struct sp_rule *rule = NULL;

	(void)p;
	atomic_long_inc(&c_enqueue);
	if (!t || !pol_enabled)
		return 0;
	spin_lock_irqsave(&pol_lock, flags);
	if (pol_enabled)
		rule = sp_match_locked(t->comm);
	spin_unlock_irqrestore(&pol_lock, flags);
	if (rule)
		sp_offer(t);
	return 0;
}

/* ops.dispatch: finish_task_switch(prev=x0), rq lock held. */
static int h_finish(struct kprobe *p, struct pt_regs *r)
{
	struct task_struct *prev;
	unsigned long flags;
	const struct sp_rule *rule = NULL;

	(void)p;
	atomic_long_inc(&c_seen);
	atomic_long_inc(&c_dispatch);
	prev = (struct task_struct *)(unsigned long)r->regs[0];
	if (!prev || !pol_enabled)
		return 0;
	spin_lock_irqsave(&pol_lock, flags);
	if (pol_enabled)
		rule = sp_match_locked(prev->comm);
	spin_unlock_irqrestore(&pol_lock, flags);
	if (rule)
		sp_offer(prev);
	return 0;
}

static long parse_signed(const char *s, int *ok)
{
	long sign = 1, v = 0;
	int seen = 0;
	*ok = 0;
	while (*s == ' ')
		s++;
	if (*s == '-') { sign = -1; s++; }
	else if (*s == '+') { s++; }
	while (*s >= '0' && *s <= '9') {
		if (v > (LONG_MAX - 9) / 10)
			return 0;
		v = v * 10 + (*s - '0');
		s++;
		seen = 1;
	}
	while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r')
		s++;
	*ok = seen && *s == '\0';
	return sign * v;
}

static ssize_t sp_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	struct sp_buf s;
	unsigned long flags;
	struct sp_rule rules[SP_MAX_RULES];
	int nr, en, i;
	unsigned int pend;

	(void)f;
	s.p = s.b; s.end = s.b + sizeof(s.b) - 1; *s.p = 0;
	spin_lock_irqsave(&pol_lock, flags);
	en = pol_enabled;
	nr = sp_nr_rules;
	memcpy(rules, sp_rules, sizeof(rules));
	pend = sp_count;
	spin_unlock_irqrestore(&pol_lock, flags);
	sb_s(&s, "sched_policy enabled="); sb_d(&s, en);
	sb_s(&s, " rules=");
	for (i = 0; i < nr; i++) {
		if (i)
			sb_s(&s, ",");
		sb_s(&s, rules[i].comm);
		sb_s(&s, ":nice=");
		sb_d(&s, rules[i].nice);
		sb_s(&s, ":cpu=");
		sb_d(&s, rules[i].cpu_hint);
	}
	if (!nr)
		sb_s(&s, "(none)");
	sb_s(&s, "\nselect="); sb_d(&s, (long)atomic_long_read(&c_select));
	sb_s(&s, " enqueue="); sb_d(&s, (long)atomic_long_read(&c_enqueue));
	sb_s(&s, " dispatch="); sb_d(&s, (long)atomic_long_read(&c_dispatch));
	sb_s(&s, " seen="); sb_d(&s, (long)atomic_long_read(&c_seen));
	sb_s(&s, " applies="); sb_d(&s, (long)atomic_long_read(&c_applies));
	sb_s(&s, " dropped="); sb_d(&s, (long)atomic_long_read(&c_dropped));
	sb_s(&s, " pending="); sb_d(&s, (long)pend);
	sb_s(&s, " unresolved="); sb_d(&s, (long)atomic_long_read(&c_unresolved));
	sb_s(&s, "\nhooks finish="); sb_d(&s, reg_finish);
	sb_s(&s, " select="); sb_d(&s, reg_select);
	sb_s(&s, " wake="); sb_d(&s, reg_wake);
	sb_s(&s, " set_user_nice="); sb_h(&s, (unsigned long)k_set_user_nice);
	sb_s(&s, "\nops select_cpu=select_task_rq enqueue=wake_up_new_task dispatch=finish_task_switch (decisions; no DSQ)\n");
	sb_s(&s, "cmds: policy <comm> <nice> [cpu=N|-1] | off | 0=reset counters\n");
	if (!k_srb) return -EIO;
	return k_srb(buf, len, off, s.b, (size_t)(s.p - s.b));
}

static ssize_t sp_write(struct file *f, const char __user *ubuf, size_t len, loff_t *pp)
{
	char tmp[128], nc[TASK_COMM_LEN]; long n; char *p, *sp; int ok; long nice;
	long cpu_hint = SP_CPU_ANY;
	unsigned long flags;
	int slot = -1, i;

	(void)f;
	if (!k_swb) return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0) return n;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	while (n > 0 && (tmp[n - 1] == '\n' || tmp[n - 1] == '\r' || tmp[n - 1] == ' '))
		tmp[--n] = '\0';
	mutex_lock(&pol_mutex);
	if (!strcmp(tmp, "off")) {
		spin_lock_irqsave(&pol_lock, flags);
		pol_enabled = 0;
		spin_unlock_irqrestore(&pol_lock, flags);
		mutex_unlock(&pol_mutex);
		return (ssize_t)len;
	}
	if (!strcmp(tmp, "0")) {
		atomic_long_set(&c_select, 0);
		atomic_long_set(&c_enqueue, 0);
		atomic_long_set(&c_dispatch, 0);
		atomic_long_set(&c_seen, 0);
		atomic_long_set(&c_applies, 0);
		atomic_long_set(&c_dropped, 0);
		mutex_unlock(&pol_mutex);
		return (ssize_t)len;
	}
	if (!strncmp(tmp, "policy ", 7)) {
		char *q;

		p = tmp + 7;
		while (*p == ' ')
			p++;
		sp = strchr(p, ' ');
		if (!sp) { mutex_unlock(&pol_mutex); return -EINVAL; }
		*sp = '\0';
		if (!*p || strlen(p) >= TASK_COMM_LEN) { mutex_unlock(&pol_mutex); return -EINVAL; }
		q = sp + 1;
		while (*q == ' ')
			q++;
		{
			char *sp2 = strchr(q, ' ');

			if (sp2) {
				char *cp = sp2 + 1;
				long cv;

				while (*cp == ' ')
					cp++;
				if (strncmp(cp, "cpu=", 4) != 0) {
					mutex_unlock(&pol_mutex);
					return -EINVAL;
				}
				cv = parse_signed(cp + 4, &ok);
				if (!ok || cv < -1 || cv > 1023) {
					mutex_unlock(&pol_mutex);
					return -EINVAL;
				}
				cpu_hint = cv;
				*sp2 = '\0';
			}
		}
		nice = parse_signed(q, &ok);
		if (!ok || nice < -20 || nice > 19) { mutex_unlock(&pol_mutex); return -EINVAL; }
		memset(nc, 0, sizeof(nc));
		strncpy(nc, p, TASK_COMM_LEN - 1);
		spin_lock_irqsave(&pol_lock, flags);
		for (i = 0; i < sp_nr_rules; i++) {
			if (!strcmp(sp_rules[i].comm, nc)) {
				slot = i;
				break;
			}
		}
		if (slot < 0) {
			if (sp_nr_rules >= SP_MAX_RULES) {
				spin_unlock_irqrestore(&pol_lock, flags);
				mutex_unlock(&pol_mutex);
				return -ENOSPC;
			}
			slot = sp_nr_rules++;
		}
		memset(&sp_rules[slot], 0, sizeof(sp_rules[slot]));
		memcpy(sp_rules[slot].comm, nc, TASK_COMM_LEN);
		sp_rules[slot].nice = nice;
		sp_rules[slot].cpu_hint = (int)cpu_hint;
		pol_enabled = 1;
		spin_unlock_irqrestore(&pol_lock, flags);
		mutex_unlock(&pol_mutex);
		schedule_delayed_work(&sp_dwork, 0);
		return (ssize_t)len;
	}
	mutex_unlock(&pol_mutex);
	return -EINVAL;
}

static const struct proc_ops sp_pops = { .proc_read = sp_read, .proc_write = sp_write };

static int sp_reg_one(struct kprobe *kp, const char *sym, kprobe_pre_handler_t h)
{
	unsigned long a = kln(sym);

	if (!a) {
		pr_err("sched_policy: %s unresolved\n", sym);
		atomic_long_inc(&c_unresolved);
		return 0;
	}
	memset(kp, 0, sizeof(*kp));
	kp->addr = (kprobe_opcode_t *)a;
	kp->pre_handler = h;
	if (register_kprobe(kp)) {
		pr_err("sched_policy: %s register failed\n", sym);
		atomic_long_inc(&c_unresolved);
		return 0;
	}
	return 1;
}

static int __init sp_init(void)
{
	proc_create_fn pcreate;
	int i;

	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) { pr_err("sched_policy: no kallsyms_lookup_name\n"); return -ENOENT; }
	INIT_DELAYED_WORK(&sp_dwork, sp_work_fn);
	/* Canonical-jump-table CFI (CONFIG_CFI_CLANG): the kernel's call_timer_fn
	 * checks that timer->function lies inside the jump table of the timer
	 * callback type. The real delayed_work_timer_fn address fails that check
	 * (CFI failure panic); the stub delayed_work_timer_fn.cfi_jt is the
	 * table entry (same trick the vendor documents in __queue_delayed_work).
	 * Module functions (sp_work_fn) need no stub: the module __cfi_check is
	 * a no-op reached via the slowpath. */
	{
		unsigned long stub = kln("delayed_work_timer_fn.cfi_jt");
		if (stub) {
			sp_dwork.timer.function = (void (*)(struct timer_list *))stub;
			pr_err("sched_policy: timer cb via cfi_jt stub %px\n", (void *)stub);
		} else {
			pr_err("sched_policy: delayed_work_timer_fn.cfi_jt unresolved\n");
		}
	}
	k_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");
	k_set_user_nice = (set_user_nice_fn)kln("set_user_nice");
	reg_finish = sp_reg_one(&kp_finish, "finish_task_switch", h_finish);
	reg_select = sp_reg_one(&kp_select, "select_task_rq", h_select);
	reg_wake = sp_reg_one(&kp_wake, "wake_up_new_task", h_wake);
	if (pcreate && k_srb)
		pde = pcreate("sched_policy", 0644, NULL, &sp_pops);
	for (i = 0; i < SP_MAX_RULES; i++)
		memset(&sp_rules[i], 0, sizeof(sp_rules[i]));
	pr_err("sched_policy: ready finish=%d select=%d wake=%d set_user_nice=%px proc=%d enabled=0\n",
	       reg_finish, reg_select, reg_wake, (void *)k_set_user_nice, pde != NULL);
	return 0;
}

static void __exit sp_exit(void)
{
	unsigned long flags;
	int i;

	spin_lock_irqsave(&pol_lock, flags);
	pol_enabled = 0;
	spin_unlock_irqrestore(&pol_lock, flags);
	/* Stop new handler invocations first, then wait for queued work. */
	if (reg_finish) unregister_kprobe(&kp_finish);
	if (reg_select) unregister_kprobe(&kp_select);
	if (reg_wake) unregister_kprobe(&kp_wake);
	cancel_delayed_work_sync(&sp_dwork);
	for (i = 0; i < SP_RING; i++) {
		struct task_struct *t;
		spin_lock_irqsave(&pol_lock, flags);
		t = sp_count ? sp_ring[sp_tail] : NULL;
		if (t) {
			sp_tail = (sp_tail + 1) % SP_RING;
			sp_count--;
		}
		spin_unlock_irqrestore(&pol_lock, flags);
		if (t)
			put_task_struct(t);
	}
	if (pde && k_remove) k_remove(pde);
	pr_err("sched_policy: exit\n");
}

module_init(sp_init);
module_exit(sp_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-006 sched_ext ops-decision entry (BACKPORT-7.4 deep entry): select_cpu/enqueue/dispatch decisions over vendor entry points");
MODULE_AUTHOR("h2");
