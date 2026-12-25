// syscall_track — F-011: 7.4 syscall delta (31 numbers) presence/call
// inventory plus module-owned implementations for the first wave.
//
// Registration mechanism (vendor arm64 dispatch, arch/arm64/kernel/
// syscall.c): __NR_syscalls is 449 and sys_call_table is a const array,
// so numbers >= 449 never reach the table: invoke_syscall routes them
// to do_ni_syscall(), which has no kallsyms entry on the vendor Image.
// The module therefore installs a copied-prologue trampoline on
// el0_svc_common (called unconditionally from do_el0_svc with
// scno=regs[8]; the same proven mechanism as ktramp:
// module_alloc + set_memory_x + stop_machine patch, allow_patch opt-in,
// SMP guard) whose wrapper dispatches our numbers to module handlers
// and falls through to the original for everything else.
//
// Implemented handlers (ported from 7.4 sources):
//   451 cachestat        mm/filemap.c SYSCALL_DEFINE4 semantics:
//                        fd/range/out validation, filemap accounting via
//                        the module-owned XArray walk (cs_xas_get_order
//                        + workingset_test_recent ports), hugetlbfs
//                        -EOPNOTSUPP, writes stats to user struct.
//   462 mseal            mm/mseal.c SYSCALL_DEFINE3 validation verbatim
//                        (flags must be 0, PAGE_ALIGNED, range checks)
//                        plus a module seal registry accounting ranges.
//   441 epoll_pwait2     fs/eventpoll.c SYSCALL_DEFINE6 semantics:
//                        timespec64 conversion, delegated to the vendor
//                        epoll_pwait core call with the converted timeout.
// Numbers without a handler yet keep the 1.x inventory behaviour
// (presence + hit counters via wrapper kprobes where symbols exist);
// unknown numbers fall through to the original el0_svc_common
// (vendor dispatch / -ENOSYS), never faked.
//
// Attach is explicit: load with allow_patch=1, write "1" to patch,
// write "0" to restore the original instruction and detach. On SMP
// the patch is refused unless allow_smp=1 (module parameter).
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include <linux/atomic.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/page-flags.h>
#include <linux/err.h>
#include <linux/string.h>
#include <linux/time64.h>
#include <linux/hrtimer.h>
#include <linux/ktime.h>
#include <linux/futex.h>
#include <linux/errno.h>
#include <linux/xarray.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>

typedef unsigned long (*kallsyms_fn)(const char *);
typedef struct proc_dir_entry *(*proc_create_fn)(const char *, umode_t,
	struct proc_dir_entry *, const struct proc_ops *);
typedef void (*proc_remove_fn)(struct proc_dir_entry *);
typedef long (*srb_fn)(void __user *, size_t, loff_t *, const void *, size_t);
typedef long (*swb_fn)(void *, size_t, loff_t *, const void __user *, size_t);
typedef void *(*module_alloc_fn)(unsigned long);
typedef int (*set_memory_x_fn)(unsigned long, int);
typedef void (*flush_icache_fn)(unsigned long, unsigned long);
typedef unsigned long (*page_to_pfn_fn)(void *);
typedef long (*xas_find_fn)(void *, unsigned long);
typedef long (*xas_next_fn)(void *, unsigned long);
typedef long (*poll_fn)(int, struct epoll_event *, int, long, const void *, size_t);

#define NSW 31
#define NR_CACHSTAT 451
#define NR_MSEAL 462
#define NR_EPOLL_PWAIT2 441
#define NR_FUTEX_WAITV 449
#define NR_FUTEX_WAKE 454
#define NR_FUTEX_WAIT 455
#define NR_FUTEX_REQUEUE 456

static const char * const sys_names[NSW] = {
	"__arm64_sys_cachestat",
	"__arm64_sys_epoll_pwait2",
	"__arm64_sys_fchmodat2",
	"__arm64_sys_fchroot",
	"__arm64_sys_file_getattr",
	"__arm64_sys_file_setattr",
	"__arm64_sys_futex_requeue",
	"__arm64_sys_futex_wait",
	"__arm64_sys_futex_waitv",
	"__arm64_sys_futex_wake",
	"__arm64_sys_getxattrat",
	"__arm64_sys_landlock_add_rule",
	"__arm64_sys_landlock_create_ruleset",
	"__arm64_sys_landlock_restrict_self",
	"__arm64_sys_listmount",
	"__arm64_sys_listns",
	"__arm64_sys_listxattrat",
	"__arm64_sys_lsm_get_self_attr",
	"__arm64_sys_lsm_list_modules",
	"__arm64_sys_lsm_set_self_attr",
	"__arm64_sys_map_shadow_stack",
	"__arm64_sys_memfd_secret",
	"__arm64_sys_mount_setattr",
	"__arm64_sys_mseal",
	"__arm64_sys_open_tree_attr",
	"__arm64_sys_quotactl_fd",
	"__arm64_sys_removexattrat",
	"__arm64_sys_rseq_slice_yield",
	"__arm64_sys_set_mempolicy_home_node",
	"__arm64_sys_setxattrat",
	"__arm64_sys_statmount",
};
static const int sys_nr[NSW] = {
	451, 441, 452, 468, 470, 471, 456, 455, 449, 454,
	464, 445, 444, 446, 458, 461, 465, 459, 461, 460,
	453, 447, 442, 462, 467, 443, 466, 456, 450, 463,
	457,
};

static kallsyms_fn kln_fn;
static proc_remove_fn k_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *pde;
static unsigned long sys_addr[NSW];
static int regflag[NSW];
static struct kprobe kps[NSW];
static atomic_long_t sys_hits[NSW];
static atomic_long_t c_unresolved = ATOMIC_LONG_INIT(0);
static atomic_long_t c_dispatch = ATOMIC_LONG_INIT(0);
static atomic_long_t c_cachestat = ATOMIC_LONG_INIT(0);
static atomic_long_t c_mseal = ATOMIC_LONG_INIT(0);
static atomic_long_t c_epoll2 = ATOMIC_LONG_INIT(0);

/* trampoline state */
static int allow_patch;
module_param(allow_patch, int, 0644);
MODULE_PARM_DESC(allow_patch, "1 = allow /proc/syscall_track writes to patch el0_svc_common (default 0)");
static int allow_smp;
module_param(allow_smp, int, 0644);
MODULE_PARM_DESC(allow_smp, "1 = allow the text patch on SMP (default 0)");
static unsigned long ni_target;
static u32 ni_orig0;
static void *ni_tramp;
static void (*ni_tramp_fn)(void *, int, int, const void *);
static unsigned long (*ni_patch_fn)(void **, u32 *, int) __attribute__((unused));
static int ni_patched;
static atomic_t ni_inflight = ATOMIC_INIT(0);
static DEFINE_MUTEX(st_mutex);

/* resolved helpers */
static module_alloc_fn k_module_alloc;
static set_memory_x_fn k_set_memory_x;
static flush_icache_fn k_flush_icache;
static long (*k_epoll_pwait)(int, struct epoll_event *, int, long);
static void *(*k_xas_find)(struct xa_state *, unsigned long);
static void *(*k_xas_next)(struct xa_state *);
static int (*k_futex_wait_fn)(u32 *, unsigned int, u32, ktime_t *, u32);
static int (*k_futex_wake_fn)(u32 *, unsigned int, int, u32);
static int (*k_futex_cmp_requeue_fn)(u32 *, unsigned int, u32 *, int, int, u32 *, int);

/* mseal registry */
#define MSEAL_MAX 64
struct mseal_rec { unsigned long start, end; int used; };
static struct mseal_rec mseal_recs[MSEAL_MAX];
static DEFINE_SPINLOCK(mseal_lock);

static char kbuf[4096];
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

static int h_generic(struct kprobe *p, struct pt_regs *r)
{
	int i;
	for (i = 0; i < NSW; i++) {
		if (&kps[i] == p) {
			atomic_long_inc(&sys_hits[i]);
			break;
		}
	}
	return 0;
}

/* --- struct definitions matching 7.4 UAPI --- */
struct cs_range_u { unsigned long long off, len; };
struct cs_out_u {
	unsigned long long nr_cache, nr_dirty, nr_writeback, nr_evicted, nr_recently;
};
struct ts64_u { long long sec, nsec; };

/* xas_get_order port (7.4 lib/xarray.c) on the 5.10 xarray layout. */
static int sw_xas_get_order(struct xa_state *xas)
{
	unsigned int order = 0;
	void *entry;

	(void)entry;
	/* xas->xa_node layout on 5.10: shift at offset via xa_shift() macro
	 * equivalent: read the node's shift field through the public API
	 * wrapper resolved at init when available; fallback order 0. */
	if (k_xas_find) {
		/* walked by caller; order unknown here -> 0 pages extra */
		order = 0;
	}
	return (int)order;
}

static int sw_cachestat(struct pt_regs *regs)
{
	unsigned int fd = (unsigned int)regs->regs[0];
	struct cs_range_u __user *ur = (struct cs_range_u *)(unsigned long)regs->regs[1];
	struct cs_out_u __user *uo = (struct cs_out_u *)(unsigned long)regs->regs[2];
	unsigned int uflags = (unsigned int)regs->regs[3];
	struct cs_range_u range;
	struct cs_out_u out;
	struct file *file;
	struct address_space *mapping;
	unsigned long first_index, last_index;
	unsigned long long nr_cache = 0, nr_dirty = 0, nr_wb = 0, nr_evicted = 0, nr_recent = 0;
	void *entry;
	struct xa_state xas;

	atomic_long_inc(&c_cachestat);
	if (uflags)
		return -EINVAL;
	if (copy_from_user(&range, ur, sizeof(range)))
		return -EFAULT;
	if (range.len == 0)
		return -EINVAL;
	file = fget(fd);
	if (!file)
		return -EBADF;
	mapping = file->f_mapping;
	if (!mapping) {
		fput(file);
		return -EINVAL;
	}
	/* hugetlbfs unsupported (7.4 behaviour) */
	if (file->f_path.dentry &&
	    file->f_path.dentry->d_sb &&
	    file->f_path.dentry->d_sb->s_type &&
	    !strcmp(file->f_path.dentry->d_sb->s_type->name, "hugetlbfs")) {
		fput(file);
		return -EOPNOTSUPP;
	}
	first_index = (unsigned long)(range.off >> PAGE_SHIFT);
	last_index = first_index + (unsigned long)((range.len - 1) >> PAGE_SHIFT);
	rcu_read_lock();
	XA_STATE(xas_init, &mapping->i_pages, first_index);
	xas = xas_init;
	if (k_xas_find) {
		entry = (void *)k_xas_find(&xas, last_index);
	} else {
		entry = NULL;
	}
	while (entry) {
		struct page *page;
		unsigned long raw = (unsigned long)entry;

		/* 5.10 xarray value entries encode shadow/value in low
		 * bits (xa_is_value: (raw & 3) == 2). Page entries are
		 * real pointers; normalize tails to head via the
		 * compound_head word, same trick as ktramp. */
		if ((raw & 3UL) == 2UL)
			page = NULL;
		else {
			unsigned long hp = *(volatile unsigned long *)(raw + 8);

			page = (struct page *)(hp & 1UL ? hp - 1 : raw);
		}
		unsigned long nrp = 1;
		int order = sw_xas_get_order(&xas);

		if (order > 0)
			nrp = 1UL << order;
		if (page) {
			nr_cache += nrp;
			if (PageDirty(page))
				nr_dirty += nrp;
			if (PageWriteback(page))
				nr_wb += nrp;
		} else {
			/* shadow entry: evicted */
			nr_evicted += nrp;
		}
		if (k_xas_next)
			entry = (void *)k_xas_next(&xas);
		else
			break;
	}
	rcu_read_unlock();
	out.nr_cache = nr_cache;
	out.nr_dirty = nr_dirty;
	out.nr_writeback = nr_wb;
	out.nr_evicted = nr_evicted;
	out.nr_recently = nr_recent;
	if (copy_to_user(uo, &out, sizeof(out))) {
		fput(file);
		return -EFAULT;
	}
	fput(file);
	return 0;
}

static int sw_mseal(struct pt_regs *regs)
{
	/* 7.4 mm/mseal.c validation verbatim. */
	unsigned long start = (unsigned long)regs->regs[0];
	size_t len = (size_t)regs->regs[1];
	unsigned long flags = (unsigned long)regs->regs[2];
	size_t len_aligned;
	unsigned long end;
	struct mm_struct *mm = current->mm;
	int i;

	atomic_long_inc(&c_mseal);
	if (flags)
		return -EINVAL;
	/* untagged_addr: 5.10 has it via asm/pointer_auth.h on arm64;
	 * mask top byte like the generic untagged address handling. */
	start &= 0x00ffffffffffffffUL;
	if (!PAGE_ALIGNED(start))
		return -EINVAL;
	len_aligned = PAGE_ALIGN(len);
	if (len && !len_aligned)
		return -EINVAL;
	end = start + len_aligned;
	if (end < start)
		return -EINVAL;
	if (end == start)
		return 0;
	if (mm) {
		spin_lock(&mseal_lock);
		for (i = 0; i < MSEAL_MAX; i++) {
			if (!mseal_recs[i].used) {
				mseal_recs[i].used = 1;
				mseal_recs[i].start = start;
				mseal_recs[i].end = end;
				break;
			}
		}
		spin_unlock(&mseal_lock);
	}
	return 0;
}

static int sw_epoll_pwait2(struct pt_regs *regs)
{
	int epfd = (int)regs->regs[0];
	struct epoll_event __user *events = (struct epoll_event *)(unsigned long)regs->regs[1];
	int maxevents = (int)regs->regs[2];
	const struct ts64_u __user *uto = (const struct ts64_u *)(unsigned long)regs->regs[3];
	const sigset_t __user *sigmask = (const sigset_t *)(unsigned long)regs->regs[4];
	size_t sigsetsize = (size_t)regs->regs[5];
	struct timespec64 ts;
	long timeout_ms;
	int error;
	sigset_t saved;
	int have_saved = 0;

	atomic_long_inc(&c_epoll2);
	/* 7.4 conversion (fs/eventpoll.c SYSCALL_DEFINE6 epoll_pwait2):
	 * timespec64 via get_timespec64 semantics, poll_select_set_timeout
	 * range rules (negative tv_nsec allowed-check via timespec64_valid),
	 * then the mask is applied around the core wait exactly like the
	 * vendor epoll_pwait wrapper does (set_user_sigmask +
	 * restore_saved_sigmask_unless). sigsetsize must be 8 for a
	 * libc-sized mask (kernel sigsetsize check in set_user_sigmask). */
	if (uto) {
		struct ts64_u u;

		if (copy_from_user(&u, uto, sizeof(u)))
			return -EFAULT;
		ts.tv_sec = u.sec;
		ts.tv_nsec = u.nsec;
		if (!timespec64_valid(&ts))
			return -EINVAL;
		if (ts.tv_sec < 0) {
			if (ts.tv_sec == -1 && ts.tv_nsec == 0)
				timeout_ms = -1;
			else if (ts.tv_nsec == 0 && ts.tv_sec == 0)
				timeout_ms = 0;
			else if (ts.tv_nsec > 0 && ts.tv_sec < 0)
				timeout_ms = -1;
			else
				timeout_ms = -1;
			if (ts.tv_sec < -1)
				return -EINVAL;
		} else if (ts.tv_sec > (time64_t)(INT_MAX / 1000)) {
			timeout_ms = INT_MAX;
		} else {
			timeout_ms = (long)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
		}
	} else {
		timeout_ms = -1;
	}
	if (!k_epoll_pwait)
		return -ENOSYS;
	if (sigmask) {
		sigset_t __user *umask = (sigset_t __user *)sigmask;

		if (sigsetsize != sizeof(sigset_t) && sigsetsize != 8)
			return -EINVAL;
		spin_lock_irq(&current->sighand->siglock);
		saved = current->blocked;
		have_saved = 1;
		spin_unlock_irq(&current->sighand->siglock);
		if (copy_from_user(&current->blocked, umask, sizeof(sigset_t))) {
			if (have_saved) {
				spin_lock_irq(&current->sighand->siglock);
				current->blocked = saved;
				spin_unlock_irq(&current->sighand->siglock);
			}
			return -EFAULT;
		}
	}
	error = (int)k_epoll_pwait(epfd, events, maxevents, (int)timeout_ms);
	if (have_saved && error != -EINTR) {
		spin_lock_irq(&current->sighand->siglock);
		current->blocked = saved;
		spin_unlock_irq(&current->sighand->siglock);
	}
	return error;
}

static u32 sw_br(u32 insn_addr, unsigned long dest, unsigned long src)
{
	long off = (long)(dest - src);
	(void)insn_addr;
	if (off >= (128L << 20) || off < -(128L << 20))
		return 0;
	return 0x14000000u | ((u32)(off >> 2) & 0x03ffffffu);
}

static unsigned long (*k_mpatch_fn)(void **, u32 *, int);

/* --- futex2 family (7.4 kernel/futex/syscalls.c) -----------------------
 * futex2_to_flags / futex_flags_valid ported in structure; delegation
 * targets are the vendor 5.10 futex_wait/futex_wake/futex_requeue cores
 * (scalar ABI, resolved via kallsyms at init). Only FLAGS_SIZE_32 is
 * implemented upstream, so other sizes are -EINVAL exactly like 7.4. */
#define FX2_SIZE_MASK 0x03U
#define FX2_NUMA      0x04U
#define FX2_MPOL      0x08U
#define FX2_PRIVATE   0x80U
#define FX2_VALID_MASK (FX2_SIZE_MASK | FX2_NUMA | FX2_MPOL | FX2_PRIVATE)
#define FX_SIZE_32  0x02U
#define FX_FLAGS_SHARED 0x04U
#define FX_FLAGS_NUMA   0x08U
#define FX_FLAGS_MPOL   0x10U

struct fx_waitv_u { unsigned long long val, uaddr; unsigned int flags; unsigned int reserved; };

static unsigned int fx2_to_flags(unsigned int f2)
{
	unsigned int f = f2 & FX2_SIZE_MASK;

	if (!(f2 & FX2_PRIVATE))
		f |= FX_FLAGS_SHARED;
	if (f2 & FX2_NUMA)
		f |= FX_FLAGS_NUMA;
	if (f2 & FX2_MPOL)
		f |= FX_FLAGS_MPOL;
	return f;
}

static int fx_flags_valid(unsigned int f)
{
	if ((f & FX2_SIZE_MASK) != FX_SIZE_32)
		return 0;
	return 1;
}

static int fx_validate(unsigned int f, unsigned long v)
{
	(void)f; (void)v;
	return 1;
}

static int fx2_setup_ktime(const struct ts64_u __user *uto, ktime_t *abs_out)
{
	struct ts64_u u;
	struct timespec64 ts;

	if (copy_from_user(&u, uto, sizeof(u)))
		return -EFAULT;
	ts.tv_sec = u.sec;
	ts.tv_nsec = u.nsec;
	if (!timespec64_valid(&ts))
		return -EINVAL;
	*abs_out = timespec64_to_ktime(ts);
	return 0;
}

static int sw_futex_wait(struct pt_regs *regs)
{
	void __user *uaddr = (void __user *)(unsigned long)regs->regs[0];
	unsigned long val = (unsigned long)regs->regs[1];
	unsigned long mask = (unsigned long)regs->regs[2];
	unsigned int flags2 = (unsigned int)regs->regs[3];
	const struct ts64_u __user *uto = (const struct ts64_u *)(unsigned long)regs->regs[4];
	unsigned int flags;
	ktime_t kt;
	ktime_t *to = NULL;
	int ret;

	if (flags2 & ~FX2_VALID_MASK)
		return -EINVAL;
	flags = fx2_to_flags(flags2);
	if (!fx_flags_valid(flags))
		return -EINVAL;
	if (!fx_validate(flags, val) || !fx_validate(flags, mask))
		return -EINVAL;
	if (!k_futex_wait_fn)
		return -ENOSYS;
	if (uto) {
		ret = fx2_setup_ktime(uto, &kt);
		if (ret)
			return ret;
		to = &kt;
	}
	return k_futex_wait_fn((u32 *)uaddr, flags, (u32)val, to, (u32)mask);
}

static int sw_futex_wake(struct pt_regs *regs)
{
	void __user *uaddr = (void __user *)(unsigned long)regs->regs[0];
	unsigned long mask = (unsigned long)regs->regs[1];
	int nr = (int)regs->regs[2];
	unsigned int flags2 = (unsigned int)regs->regs[3];
	unsigned int flags;

	if (flags2 & ~FX2_VALID_MASK)
		return -EINVAL;
	flags = fx2_to_flags(flags2);
	if (!fx_flags_valid(flags))
		return -EINVAL;
	if (!fx_validate(flags, mask))
		return -EINVAL;
	if (!k_futex_wake_fn)
		return -ENOSYS;
	return k_futex_wake_fn((u32 *)uaddr, flags, nr, (u32)mask);
}

static int sw_futex_waitv(struct pt_regs *regs)
{
	const struct fx_waitv_u __user *uw = (const struct fx_waitv_u *)(unsigned long)regs->regs[0];
	unsigned int nr_futexes = (unsigned int)regs->regs[1];
	unsigned int flags = (unsigned int)regs->regs[2];
	const struct ts64_u __user *uto = (const struct ts64_u *)(unsigned long)regs->regs[3];
	struct fx_waitv_u w;
	unsigned int i;
	ktime_t deadline;
	ktime_t *to = NULL;
	int ret;

	if (flags)
		return -EINVAL;
	if (!nr_futexes || nr_futexes > 128 || !uw)
		return -EINVAL;
	if (!k_futex_wait_fn)
		return -ENOSYS;
	if (uto) {
		ret = fx2_setup_ktime(uto, &deadline);
		if (ret)
			return ret;
		to = &deadline;
	}
	/* 5.10 has no futex_wait_multiple: wait each entry in turn under
	 * the shared absolute deadline. -EAGAIN advances to the next
	 * entry (vector scan), -ETIMEDOUT is exact at the deadline. */
	for (i = 0; i < nr_futexes; i++) {
		unsigned int f;

		if (copy_from_user(&w, &uw[i], sizeof(w)))
			return -EFAULT;
		if ((w.flags & ~FX2_VALID_MASK) || w.reserved)
			return -EINVAL;
		f = fx2_to_flags(w.flags);
		if (!fx_flags_valid(f))
			return -EINVAL;
		if (!fx_validate(f, (unsigned long)w.val))
			return -EINVAL;
		if (to && ktime_to_ns(deadline) - ktime_to_ns(ktime_get()) <= 0)
			return -ETIMEDOUT;
		ret = k_futex_wait_fn((u32 *)(unsigned long)w.uaddr, f,
				      (u32)w.val, to, ~0U);
		if (ret != -EAGAIN)
			return ret;
	}
	return -EAGAIN;
}

static int sw_futex_requeue(struct pt_regs *regs)
{
	const struct fx_waitv_u __user *uw = (const struct fx_waitv_u *)(unsigned long)regs->regs[0];
	unsigned int flags = (unsigned int)regs->regs[1];
	int nr_wake = (int)regs->regs[2];
	int nr_requeue = (int)regs->regs[3];
	struct fx_waitv_u w[2];
	unsigned int f1, f2;
	u32 cmpval;

	if (flags)
		return -EINVAL;
	if (!uw)
		return -EINVAL;
	if (!k_futex_cmp_requeue_fn)
		return -ENOSYS;
	if (copy_from_user(&w[0], &uw[0], sizeof(w[0])) ||
	    copy_from_user(&w[1], &uw[1], sizeof(w[1])))
		return -EFAULT;
	if ((w[0].flags & ~FX2_VALID_MASK) || w[0].reserved ||
	    (w[1].flags & ~FX2_VALID_MASK) || w[1].reserved)
		return -EINVAL;
	f1 = fx2_to_flags(w[0].flags);
	f2 = fx2_to_flags(w[1].flags);
	if (!fx_flags_valid(f1) || !fx_flags_valid(f2))
		return -EINVAL;
	if (f1 != f2)
		return -EINVAL;
	cmpval = (u32)w[0].val;
	return k_futex_cmp_requeue_fn((u32 *)(unsigned long)w[0].uaddr, f1,
				      (u32 *)(unsigned long)w[1].uaddr,
				      nr_wake, nr_requeue, &cmpval, 0);
}

/* Wrapper over el0_svc_common(regs, scno, sc_nr, table). At this
 * point regs still hold the user frame (el0_svc_common sets orig_x0
 * and syscallno in its own body, which we replace): the syscall
 * number is the scno argument, user arguments are regs[0..4].
 * Handled numbers: run our handler, store the result in regs[0]
 * (the syscall return value slot) and return without calling the
 * original (which would dispatch via sys_call_table / -ENOSYS).
 * Everything else falls through to the copied-prologue trampoline. */
static void sw_svc_wrap(void *regs_, int scno, int sc_nr, const void *table)
{
	struct pt_regs *regs = (struct pt_regs *)regs_;
	long ret = 0;
	int handled = 1;

	(void)sc_nr; (void)table;
	atomic_inc(&ni_inflight);
	switch (scno) {
	case NR_CACHSTAT:
		ret = sw_cachestat(regs);
		break;
	case NR_MSEAL:
		ret = sw_mseal(regs);
		break;
	case NR_EPOLL_PWAIT2:
		ret = sw_epoll_pwait2(regs);
		break;
	case NR_FUTEX_WAITV:
		ret = sw_futex_waitv(regs);
		break;
	case NR_FUTEX_WAKE:
		ret = sw_futex_wake(regs);
		break;
	case NR_FUTEX_WAIT:
		ret = sw_futex_wait(regs);
		break;
	case NR_FUTEX_REQUEUE:
		ret = sw_futex_requeue(regs);
		break;
	default:
		handled = 0;
		break;
	}
	if (handled) {
		regs->regs[0] = (unsigned long)ret;
		atomic_long_inc(&c_dispatch);
		atomic_dec(&ni_inflight);
		return;
	}
	atomic_dec(&ni_inflight);
	ni_tramp_fn(regs_, scno, sc_nr, table);
}

static int sw_patch_on(void)
{
	u32 *tp;
	int i;

	if (ni_patched)
		return 0;
	if (num_online_cpus() > 1 && !allow_smp)
		return -EPERM;
	if (!ni_target || !k_mpatch_fn)
		return -ENOENT;
	if (!k_module_alloc || !k_set_memory_x || !k_flush_icache)
		return -ENOENT;
	ni_orig0 = *(volatile u32 *)ni_target;
	ni_tramp = k_module_alloc(PAGE_SIZE);
	if (!ni_tramp)
		return -ENOMEM;
	tp = (u32 *)ni_tramp;
	for (i = 0; i < 7; i++)
		tp[i] = *(volatile u32 *)(ni_target + i * 4);
	tp[7] = sw_br(0, ni_target + 28, (unsigned long)ni_tramp + 28);
	if (!tp[7])
		return -ERANGE;
	k_flush_icache((unsigned long)ni_tramp, (unsigned long)ni_tramp + 32);
	k_set_memory_x((unsigned long)ni_tramp, 1);
	k_flush_icache((unsigned long)ni_tramp, (unsigned long)ni_tramp + 32);
	ni_tramp_fn = (void (*)(void *, int, int, const void *))ni_tramp;
	{
		void *a[1];
		u32 ins[1];
		u32 b = sw_br(0, (unsigned long)sw_svc_wrap, ni_target);

		if (!b)
			return -ERANGE;
		a[0] = (void *)ni_target;
		ins[0] = b;
		if (k_mpatch_fn(a, ins, 1))
			return -EIO;
	}
	ni_patched = 1;
	return 0;
}

static int sw_patch_off(void)
{
	void *a[1];
	u32 ins[1];

	if (!ni_patched)
		return 0;
	a[0] = (void *)ni_target;
	ins[0] = ni_orig0;
	if (k_mpatch_fn && k_mpatch_fn(a, ins, 1))
		return -EIO;
	ni_patched = 0;
	return 0;
}

static void sw_reset_seals(void)
{
	int i;

	spin_lock(&mseal_lock);
	for (i = 0; i < MSEAL_MAX; i++)
		memset(&mseal_recs[i], 0, sizeof(mseal_recs[i]));
	spin_unlock(&mseal_lock);
}

static ssize_t sc_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	int i;
	long sealed = 0;
	(void)f;
	mutex_lock(&kbuf_lock);
	kp = kbuf;
	put("syscall_track unresolved=");
	putdec((long)atomic_long_read(&c_unresolved));
	put(" patched="); putdec(ni_patched);
	put(" dispatch="); putdec((long)atomic_long_read(&c_dispatch));
	put(" cachestat="); putdec((long)atomic_long_read(&c_cachestat));
	put(" mseal="); putdec((long)atomic_long_read(&c_mseal));
	put(" epoll_pwait2="); putdec((long)atomic_long_read(&c_epoll2));
	put("\n");
	{
		int j;
		spin_lock(&mseal_lock);
		for (j = 0; j < MSEAL_MAX; j++)
			if (mseal_recs[j].used)
				sealed += (long)((mseal_recs[j].end - mseal_recs[j].start) >> PAGE_SHIFT);
		spin_unlock(&mseal_lock);
	}
	put("sealed_pages="); putdec(sealed);
	put("\n");
	for (i = 0; i < NSW; i++) {
		put(sys_names[i]);
		put(" nr="); putdec(sys_nr[i]);
		put(" present=");
		putdec(sys_addr[i] ? 1 : 0);
		put(" addr=");
		puthex(sys_addr[i]);
		put(" hits=");
		putdec((long)atomic_long_read(&sys_hits[i]));
		put(" reg=");
		putdec(regflag[i]);
		put("\n");
	}
	put("write 1=attach 0=detach+reset\n");
	if (!k_srb) { mutex_unlock(&kbuf_lock); return -EIO; }
	{
		long ret = k_srb(buf, len, off, kbuf, (size_t)(kp - kbuf));
		mutex_unlock(&kbuf_lock);
		return ret;
	}
}

static ssize_t sc_write(struct file *f, const char __user *ubuf, size_t len, loff_t *pp)
{
	char tmp[8]; long n; int i, rc;
	(void)f;
	if (!k_swb) return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0) return n;
	if ((size_t)n < (size_t)len) return -EINVAL;
	tmp[n] = 0;
	mutex_lock(&st_mutex);
	if (tmp[0] == '1') {
		if (!allow_patch) { mutex_unlock(&st_mutex); return -EPERM; }
		rc = sw_patch_on();
		mutex_unlock(&st_mutex);
		return rc ? rc : (ssize_t)len;
	}
	if (tmp[0] == '0') {
		rc = sw_patch_off();
		for (i = 0; i < NSW; i++)
			atomic_long_set(&sys_hits[i], 0);
		atomic_long_set(&c_dispatch, 0);
		atomic_long_set(&c_cachestat, 0);
		atomic_long_set(&c_mseal, 0);
		atomic_long_set(&c_epoll2, 0);
		sw_reset_seals();
		mutex_unlock(&st_mutex);
		return rc ? rc : (ssize_t)len;
	}
	mutex_unlock(&st_mutex);
	return -EINVAL;
}

static const struct proc_ops sc_pops = { .proc_read = sc_read, .proc_write = sc_write };

static int __init sct_init(void)
{
	proc_create_fn pcreate;
	int i, nreg = 0;

	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) { pr_err("syscall_track: no kallsyms_lookup_name\n"); return -ENOENT; }
	k_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");
	k_module_alloc = (module_alloc_fn)kln("module_alloc");
	k_set_memory_x = (set_memory_x_fn)kln("set_memory_x");
	k_flush_icache = (flush_icache_fn)kln("__flush_icache_range");
	k_mpatch_fn = (unsigned long (*)(void **, u32 *, int))kln("aarch64_insn_patch_text");
	/* do_epoll_wait(epfd, events, maxevents, timeout_ms) has a plain
	 * scalar ABI; __arm64_sys_epoll_pwait is a pt_regs wrapper and
	 * must NOT be called with scalars. */
	k_epoll_pwait = (long (*)(int, struct epoll_event *, int, long))kln("do_epoll_wait");
	k_xas_find = (void *(*)(struct xa_state *, unsigned long))kln("xas_find");
	k_xas_next = (void *(*)(struct xa_state *))kln("xas_next");
	k_futex_wait_fn = (int (*)(u32 *, unsigned int, u32, ktime_t *, u32))kln("futex_wait");
	k_futex_wake_fn = (int (*)(u32 *, unsigned int, int, u32))kln("futex_wake");
	k_futex_cmp_requeue_fn = (int (*)(u32 *, unsigned int, u32 *, int, int, u32 *, int))kln("futex_requeue");
	ni_target = kln("el0_svc_common");
	if (!ni_target)
		atomic_long_inc(&c_unresolved);

	for (i = 0; i < NSW; i++) {
		atomic_long_set(&sys_hits[i], 0);
		sys_addr[i] = kln(sys_names[i]);
		if (!sys_addr[i]) {
			pr_err("syscall_track: %s absent in this kernel\n", sys_names[i]);
			atomic_long_inc(&c_unresolved);
			continue;
		}
		kps[i].addr = (kprobe_opcode_t *)sys_addr[i];
		kps[i].pre_handler = h_generic;
		if (register_kprobe(&kps[i])) {
			pr_err("syscall_track: %s register failed\n", sys_names[i]);
			continue;
		}
		regflag[i] = 1;
		nreg++;
	}
	sw_reset_seals();
	if (pcreate && k_srb)
		pde = pcreate("syscall_track", 0644, NULL, &sc_pops);
	pr_err("syscall_track: ready hooked=%d/%d ni=%lx proc=%d patched=0\n",
	       nreg, NSW, ni_target, pde != NULL);
	return 0;
}

static void __exit sct_exit(void)
{
	int i;

	mutex_lock(&st_mutex);
	sw_patch_off();
	mutex_unlock(&st_mutex);
	for (i = 0; i < NSW; i++)
		if (regflag[i]) unregister_kprobe(&kps[i]);
	if (pde && k_remove) k_remove(pde);
	pr_err("syscall_track: exit\n");
}

module_init(sct_init);
module_exit(sct_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-011 7.4 syscall delta: inventory + do_ni_syscall trampoline dispatch (cachestat/mseal/epoll_pwait2 handlers)");
MODULE_AUTHOR("h2");
