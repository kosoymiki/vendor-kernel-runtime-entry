// vma_wrap — F-002 deep entry point for BACKPORT-7.4 (VMA rework).
//
// Design note (2026-12-21): the first implementation patched do_mmap with
// a copied-prologue trampoline via aarch64_insn_patch_text. On QEMU (1 CPU)
// it passed; on the real SMP device the attach hard-hung the system with
// no panic trace. The entry point was therefore redesigned: kretprobe on
// do_mmap — entry_handler captures the arguments into a shadow slot,
// ret_handler fills in the return address. Zero text patching, reversible
// unregister.
//
// 1.1.0 (2026-12-22): full VMA lifecycle registry backported from the 7.4
// mm/vma.c decision semantics. A per-mm shadow registry (32 mm slots x 64
// interval records) is fed from every lifecycle entry point and applies
// the 7.4 merge/split/modify decisions to the shadow state:
//   - do_mmap (kretprobe): insert on success; merge with neighbours when
//     can_vma_merge_left/right hold (adjacency + is_mergeable_vma:
//     vm_file equal, vm_flags equal modulo VMA_IGNORE_MERGE_FLAGS
//     (VMA_STICKY_FLAGS), pgoff adjacency; anon rmap compatibility per
//     is_mergeable_anon_vma, approximated both-zero for fresh VMAs).
//   - __do_munmap (kprobe): remove/trim/split overlapped records
//     (do_vmi_align_munmap analogue on the shadow).
//   - do_mprotect_pkey (kprobe): partial overlaps split first
//     (vma_split analogue), covered records take the new prot.
//   - mremap (kretprobe __arm64_sys_mremap): args via syscall_get_arguments
//     semantics (orig_x0 + regs[1..5] inside the wrapper pt_regs);
//     shadow move applied only on success, dst = real return value.
//   - do_brk_flags (kprobe): brk growth inserts a record (vendor 5.10
//     builds the brk VMA directly, no do_mmap call, so no double count).
//   - exit_mmap (kprobe): drop the mm slot before the mm is freed.
// The registry is pure observability: it never mutates kernel VMAs.
//
// ABI (vendor 5.10):
//   do_mmap(file=x0, addr=x1, len=x2, prot=x3, flags=x4, pgoff=x5, ...)
//   __do_munmap(mm=x0, start=x1, len=x2, ...)
//   do_mprotect_pkey(start=x0, len=x1, prot=x2, pkey=x3)
//   __arm64_sys_mremap: wrapper takes pt_regs* in x0; user args are
//     orig_x0, regs[1], regs[2], regs[3], regs[4] of that pt_regs
//   do_brk_flags(addr=x0, len=x1, flags=x2, ...)
//   exit_mmap(mm=x0)
//
// Attach is explicit and opt-in: load with allow_patch=1, then write "1" to
// register the probes; write "0" to unregister and reset. Default load
// state is detached (no probe registered).
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include <linux/atomic.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/err.h>
#include <linux/mman.h>

typedef unsigned long (*kallsyms_fn)(const char *);
typedef struct proc_dir_entry *(*proc_create_fn)(const char *, umode_t,
	struct proc_dir_entry *, const struct proc_ops *);
typedef void (*proc_remove_fn)(struct proc_dir_entry *);
typedef long (*srb_fn)(void __user *, size_t, loff_t *, const void *, size_t);
typedef long (*swb_fn)(void *, size_t, loff_t *, const void __user *, size_t);

#define SHADOW_N 64
struct shadow_vma {
	unsigned long addr, len, prot, flags, ret;
	int pid;
	char comm[TASK_COMM_LEN];
	unsigned int seq;
};

/* --- lifecycle registry (7.4 mm/vma.c shadow) --------------------------- */
#define VW_MM_SLOTS 32
#define VW_MM_RECS  64
struct vw_rec {
	unsigned long start, end, pgoff, flags, file, prot;
};
struct vw_mm {
	unsigned long mm;
	unsigned int n;
	struct vw_rec r[VW_MM_RECS];
};

static kallsyms_fn kln_fn;
static proc_remove_fn k_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *pde;

static int attached;
static int allow_patch;
module_param(allow_patch, int, 0644);
MODULE_PARM_DESC(allow_patch, "1 = allow /proc/vma_wrap writes to register the probes (default 0)");
static DEFINE_MUTEX(vw_mutex);
static DEFINE_SPINLOCK(reg_lock);

static atomic_long_t wrap_calls = ATOMIC_LONG_INIT(0);
static atomic_long_t patch_errors = ATOMIC_LONG_INIT(0);
static atomic_t shadow_next = ATOMIC_INIT(0);
static struct shadow_vma shadow[SHADOW_N];
static struct kretprobe krp;
static struct kprobe kp_munmap, kp_mprotect, kp_brk, kp_exitmm;
static struct kretprobe mrkrp;
static int reg_munmap, reg_mprotect, reg_mremap, reg_brk, reg_exitmm;

static struct vw_mm vw_mms[VW_MM_SLOTS];
static atomic_long_t c_ins, c_mergeL, c_mergeR, c_mergeB, c_splits;
static atomic_long_t c_trims, c_removes, c_modifys, c_mremaps, c_brks;
static atomic_long_t c_drops, c_fulldrops;
static atomic_long_t c_mremap_hits;

#ifdef CONFIG_MEM_SOFT_DIRTY
#define VW_STICKY_MASK VM_SOFTDIRTY
#else
#define VW_STICKY_MASK 0UL
#endif

struct vw_buf { char *p; char *end; char b[1536]; };
static void sb_c(struct vw_buf *s, char c) { if (s->p < s->end) *s->p++ = c; *s->p = 0; }
static void sb_s(struct vw_buf *s, const char *t) { while (*t) sb_c(s, *t++); }
static void sb_h(struct vw_buf *s, unsigned long v)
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
static void sb_d(struct vw_buf *s, long v)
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

/* --- registry ops (reg_lock held) --------------------------------------- */
static struct vw_mm *vw_find(unsigned long mm, int create)
{
	int i;
	struct vw_mm *free_slot = NULL;

	if (!mm)
		return NULL;
	for (i = 0; i < VW_MM_SLOTS; i++) {
		if (vw_mms[i].mm == mm)
			return &vw_mms[i];
		if (!vw_mms[i].mm && !free_slot)
			free_slot = &vw_mms[i];
	}
	if (create && free_slot) {
		free_slot->mm = mm;
		free_slot->n = 0;
		return free_slot;
	}
	return NULL;
}

/* do_mmap flags regs carry MAP_* input bits (x4), not vm_flags bits.
 * Map them onto the vm_flags-relevant classes the way do_mmap does
 * (VM_SHARED/MAP_SHARED, VM_MAYREAD|VM_MAYWRITE from prot) so that
 * mergeability compares semantically, like is_mergeable_vma on
 * recorded VMAs. */
static unsigned long vw_map_flags(unsigned long mapflags, unsigned long prot)
{
	unsigned long f = 0;

	if (mapflags & 0x01UL)	/* MAP_SHARED */
		f |= 0x1UL << 0;	/* VM_SHARED class bit */
	if (prot & 0x1UL)
		f |= 0x1UL << 1;	/* VM_MAYREAD class */
	if (prot & 0x2UL)
		f |= 0x1UL << 2;	/* VM_MAYWRITE class */
	if (mapflags & 0x20UL)	/* MAP_ANONYMOUS */
		f |= 0x1UL << 3;	/* anon class */
	return f;
}

static int vw_compat(const struct vw_rec *a, unsigned long bstart,
		     unsigned long bend, unsigned long bflags,
		     unsigned long bfile, unsigned long bpgoff)
{
	/* is_mergeable_vma: same file, flags equal modulo sticky mask. */
	if (a->file != bfile)
		return 0;
	if (((a->flags ^ bflags) & ~VW_STICKY_MASK) != 0)
		return 0;
	/* pgoff adjacency: left record end pgoff == right start pgoff. */
	if (a->pgoff + ((a->end - a->start) >> PAGE_SHIFT) != bpgoff)
		return 0;
	(void)bstart; (void)bend;
	return 1;
}

static void vw_insert_rec(struct vw_mm *s, unsigned int idx,
			  const struct vw_rec *r)
{
	unsigned int i;

	if (s->n >= VW_MM_RECS)
		return;
	for (i = s->n; i > idx; i--)
		s->r[i] = s->r[i - 1];
	s->r[idx] = *r;
	s->n++;
}

static void vw_delete_rec(struct vw_mm *s, unsigned int idx)
{
	unsigned int i;

	for (i = idx + 1; i < s->n; i++)
		s->r[i - 1] = s->r[i];
	if (s->n)
		s->n--;
	memset(&s->r[s->n], 0, sizeof(s->r[s->n]));
}

/* Insert [start,end) applying 7.4 merge decisions against neighbours. */
static void vw_rec_insert(unsigned long mm, unsigned long start,
			  unsigned long end, unsigned long flags,
			  unsigned long file, unsigned long pgoff,
			  unsigned long prot)
{
	struct vw_mm *s = vw_find(mm, 1);
	struct vw_rec nr, *prev = NULL, *next = NULL;
	unsigned int i, pidx = 0, nidx = 0;
	int mergeL = 0, mergeR = 0;

	if (!s) {
		atomic_long_inc(&c_fulldrops);
		return;
	}
	nr.start = start; nr.end = end; nr.pgoff = pgoff;
	nr.flags = flags; nr.file = file; nr.prot = prot;
	for (i = 0; i < s->n; i++) {
		if (s->r[i].end <= start) {
			prev = &s->r[i];
			pidx = i;
		}
		if (s->r[i].start >= end && !next) {
			next = &s->r[i];
			nidx = i;
		}
	}
	if (prev && prev->end == start &&
	    vw_compat(prev, start, end, flags, file, pgoff))
		mergeL = 1;
	if (next && next->start == end) {
		/* can_vma_merge_before: new end pgoff == next pgoff. */
		if (file == next->file &&
		    (((flags ^ next->flags) & ~VW_STICKY_MASK) == 0) &&
		    pgoff + ((end - start) >> PAGE_SHIFT) == next->pgoff)
			mergeR = 1;
	}
	atomic_long_inc(&c_ins);
	if (mergeL) {
		prev->end = end;
		atomic_long_inc(&c_mergeL);
		if (mergeR) {
			/* absorb next (anon compat: fresh records are anon-less) */
			prev->end = next->end;
			vw_delete_rec(s, nidx);
			atomic_long_inc(&c_mergeB);
		}
		return;
	}
	if (mergeR) {
		next->start = start;
		next->pgoff = pgoff;
		next->flags = flags;
		atomic_long_inc(&c_mergeR);
		return;
	}
	if (s->n >= VW_MM_RECS) {
		atomic_long_inc(&c_fulldrops);
		return;
	}
	/* insert sorted at nidx (first record with start >= end) */
	vw_insert_rec(s, next ? nidx : s->n, &nr);
	(void)pidx;
}

/* Apply a range operation: mode 0 = remove (munmap), 1 = prot change. */
static void vw_rec_range(unsigned long mm, unsigned long start,
			 unsigned long end, int mode, unsigned long prot)
{
	struct vw_mm *s = vw_find(mm, 0);
	unsigned int i;

	if (!s || end <= start)
		return;
	i = 0;
	while (i < s->n) {
		struct vw_rec *r = &s->r[i];
		unsigned long rs, re;

		if (r->end <= start || r->start >= end) {
			i++;
			continue;
		}
		rs = r->start < start ? r->start : start;
		re = r->end > end ? r->end : end;
		if (r->start >= start && r->end <= end) {
			/* fully covered */
			if (mode == 1) {
				r->prot = prot;
				atomic_long_inc(&c_modifys);
				i++;
			} else {
				vw_delete_rec(s, i);
				atomic_long_inc(&c_removes);
			}
			continue;
		}
		if (r->start < start && r->end > end) {
			/* interior hole: split into two records */
			struct vw_rec tail = *r;

			if (s->n >= VW_MM_RECS) {
				atomic_long_inc(&c_fulldrops);
				i++;
				continue;
			}
			r->end = start;
			tail.start = end;
			tail.pgoff = r->pgoff + ((end - r->start) >> PAGE_SHIFT);
			vw_insert_rec(s, i + 1, &tail);
			atomic_long_inc(&c_splits);
			if (mode == 1) {
				/* covered middle takes new prot: it is the
				 * gap between the two records; both kept
				 * parts keep their prot. Nothing overlaps
				 * the hole itself once split. */
				atomic_long_inc(&c_modifys);
			}
			i += 2;
			continue;
		}
		if (r->start < start) {
			/* left partial: trim right edge */
			r->end = start;
			atomic_long_inc(&c_trims);
			if (mode == 1) {
				r->prot = prot;
				atomic_long_inc(&c_modifys);
			}
			i++;
			continue;
		}
		/* right partial: trim left edge */
		r->pgoff += (end - r->start) >> PAGE_SHIFT;
		r->start = end;
		atomic_long_inc(&c_trims);
		if (mode == 1) {
			r->prot = prot;
			atomic_long_inc(&c_modifys);
		}
		i++;
		(void)rs; (void)re;
	}
}

static void vw_rec_drop_mm(unsigned long mm)
{
	struct vw_mm *s = vw_find(mm, 0);

	if (s) {
		memset(s, 0, sizeof(*s));
		atomic_long_inc(&c_drops);
	}
}

static void vw_rec_reset(void)
{
	memset(vw_mms, 0, sizeof(vw_mms));
	atomic_long_set(&c_ins, 0);
	atomic_long_set(&c_mergeL, 0);
	atomic_long_set(&c_mergeR, 0);
	atomic_long_set(&c_mergeB, 0);
	atomic_long_set(&c_splits, 0);
	atomic_long_set(&c_trims, 0);
	atomic_long_set(&c_removes, 0);
	atomic_long_set(&c_modifys, 0);
	atomic_long_set(&c_mremaps, 0);
	atomic_long_set(&c_brks, 0);
	atomic_long_set(&c_drops, 0);
	atomic_long_set(&c_fulldrops, 0);
	atomic_long_set(&c_mremap_hits, 0);
}

/* --- do_mmap kretprobe (entry captures args, ret inserts) --------------- */
struct vw_pending {
	unsigned int slot;
	unsigned long mm, file, pgoff, flags, prot, addr, len;
};

static int kr_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	unsigned int slot = (unsigned int)atomic_inc_return(&shadow_next) & (SHADOW_N - 1);
	struct shadow_vma *e = &shadow[slot];
	struct vw_pending *pd = (struct vw_pending *)ri->data;

	pd->slot = slot;
	pd->mm = current->mm ? (unsigned long)current->mm : 0;
	pd->file = (unsigned long)regs->regs[0];
	pd->addr = (unsigned long)regs->regs[1];
	pd->len = (unsigned long)regs->regs[2];
	pd->prot = (unsigned long)regs->regs[3];
	pd->flags = (unsigned long)regs->regs[4];
	pd->pgoff = (unsigned long)regs->regs[5];
	e->seq++;
	smp_wmb();
	e->addr = pd->addr;
	e->len = pd->len;
	e->prot = pd->prot;
	e->flags = pd->flags;
	e->ret = 0;
	e->pid = current->pid;
	memcpy(e->comm, current->comm, TASK_COMM_LEN);
	e->comm[TASK_COMM_LEN - 1] = '\0';
	smp_wmb();
	e->seq++;
	return 0;
}

static int kr_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct vw_pending *pd = (struct vw_pending *)ri->data;
	unsigned int slot = pd->slot;
	struct shadow_vma *e;
	unsigned long ret = (unsigned long)regs->regs[0];

	if (slot < SHADOW_N) {
		e = &shadow[slot];
		e->seq++;
		smp_wmb();
		e->ret = ret;
		smp_wmb();
		e->seq++;
	}
	atomic_long_inc(&wrap_calls);
	if (pd->mm && pd->len && !IS_ERR_VALUE(ret)) {
		spin_lock(&reg_lock);
		vw_rec_insert(pd->mm, ret, ret + PAGE_ALIGN(pd->len),
			      vw_map_flags(pd->flags, pd->prot), pd->file,
			      pd->pgoff, pd->prot);
		spin_unlock(&reg_lock);
	}
	return 0;
}

/* --- other lifecycle kprobes -------------------------------------------- */
static int h_munmap(struct kprobe *p, struct pt_regs *r)
{
	unsigned long mm = (unsigned long)r->regs[0];
	unsigned long start = (unsigned long)r->regs[1];
	unsigned long len = (unsigned long)r->regs[2];
	(void)p;
	if (mm && len) {
		spin_lock(&reg_lock);
		vw_rec_range(mm, start, start + len, 0, 0);
		spin_unlock(&reg_lock);
	}
	return 0;
}

static int h_mprotect(struct kprobe *p, struct pt_regs *r)
{
	unsigned long start = (unsigned long)r->regs[0];
	unsigned long len = (unsigned long)r->regs[1];
	unsigned long prot = (unsigned long)r->regs[2];
	(void)p;
	if (current->mm && len) {
		spin_lock(&reg_lock);
		vw_rec_range((unsigned long)current->mm, start, start + len, 1, prot);
		spin_unlock(&reg_lock);
	}
	return 0;
}

/* mremap via kretprobe on __arm64_sys_mremap.
 *
 * ABI (vendor arch/arm64/kernel/syscall.c:34-55,98,155 and
 * arch/arm64/include/asm/syscall.h:66-74): the syscall wrapper takes
 * `struct pt_regs *regs` in x0; the user arguments live INSIDE that
 * pt_regs: arg0 = orig_x0, arg1..arg5 = regs[1..5]. This is exactly
 * what syscall_get_arguments() reads. A plain kprobe pre_handler on
 * the wrapper therefore sees a pt_regs* in x0, not the arguments.
 *
 * Entry extracts (addr, old_len, new_len, flags, new_addr) into the
 * per-instance pending record; the shadow move is applied in the
 * return handler only on success, with dst = the real return value
 * (mremap returns the new address, mm/mremap.c ret paths). */
struct vw_mremap_pending {
	unsigned long mm, addr, old_len, new_len, flags, new_addr;
};

static int mr_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct vw_mremap_pending *pd = (struct vw_mremap_pending *)ri->data;
	struct pt_regs *sregs = (struct pt_regs *)(unsigned long)regs->regs[0];

	pd->mm = current->mm ? (unsigned long)current->mm : 0;
	if (!sregs) {
		pd->addr = 0;
		return 0;
	}
	/* syscall_get_arguments() semantics (asm/syscall.h:66-74) */
	pd->addr = (unsigned long)sregs->orig_x0;
	pd->old_len = (unsigned long)sregs->regs[1];
	pd->new_len = (unsigned long)sregs->regs[2];
	pd->flags = (unsigned long)sregs->regs[3];
	pd->new_addr = (unsigned long)sregs->regs[4];
	atomic_long_inc(&c_mremap_hits);

	return 0;
}

static int mr_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct vw_mremap_pending *pd = (struct vw_mremap_pending *)ri->data;
	unsigned long ret = (unsigned long)regs->regs[0];
	unsigned long mm = pd->mm;
	unsigned long addr, old_len, new_len, dst;
	struct vw_mm *s = NULL;
	struct vw_rec moved;
	unsigned int i;
	int have = 0;

	if (IS_ERR_VALUE(ret))
		return 0;
	addr = pd->addr;
	old_len = PAGE_ALIGN(pd->old_len);
	new_len = PAGE_ALIGN(pd->new_len);
	dst = ret;
	if (!mm || !old_len || !new_len)
		return 0;
	spin_lock(&reg_lock);
	/* Snapshot the record covering addr BEFORE any mutation;
	 * vw_rec_range below re-indexes the array, so no pointer or
	 * index into s->r[] may be carried across those calls. */
	s = vw_find(mm, 0);
	if (s) {
		/* Exact cover first; otherwise the nearest record to
		 * the left (the shadow may have been split/trimmed by
		 * earlier ops while the kernel VMA still covers addr,
		 * mirroring find_vma in the real mremap path). */
		for (i = 0; i < s->n; i++) {
			if (s->r[i].start <= addr && addr < s->r[i].end) {
				moved = s->r[i];
				have = 1;
				break;
			}
		}
		if (!have) {
			for (i = 0; i < s->n; i++) {
				if (s->r[i].end <= addr) {
					moved = s->r[i];
					have = 1;
				}
			}
		}
	}
	if (have) {
		unsigned int at;

		moved.pgoff += (addr - moved.start) >> PAGE_SHIFT;
		/* Drop the old range, clear any record spanning the
		 * destination (MREMAP_FIXED semantics), then insert
		 * the moved record at its sorted position. */
		vw_rec_range(mm, addr, addr + old_len, 0, 0);
		if (dst != addr)
			vw_rec_range(mm, dst, dst + new_len, 0, 0);
		s = vw_find(mm, 1);
		if (s && s->n < VW_MM_RECS) {
			struct vw_rec nr2 = moved;

			nr2.start = dst;
			nr2.end = dst + new_len;
			at = 0;
			while (at < s->n && s->r[at].start < dst)
				at++;
			vw_insert_rec(s, at, &nr2);
		}
		atomic_long_inc(&c_mremaps);
	}
	spin_unlock(&reg_lock);
	return 0;
}

static int h_brk(struct kprobe *p, struct pt_regs *r)
{
	unsigned long addr = (unsigned long)r->regs[0];
	unsigned long len = (unsigned long)r->regs[1];
	unsigned long mm = current->mm ? (unsigned long)current->mm : 0;
	(void)p;
	if (mm && len) {
		spin_lock(&reg_lock);
		vw_rec_insert(mm, addr, addr + PAGE_ALIGN(len),
			      VM_DATA_DEFAULT_FLAGS | VM_ACCOUNT, 0,
			      addr >> PAGE_SHIFT, PROT_READ | PROT_WRITE);
		atomic_long_inc(&c_brks);
		spin_unlock(&reg_lock);
	}
	return 0;
}

static int h_exitmm(struct kprobe *p, struct pt_regs *r)
{
	unsigned long mm = (unsigned long)r->regs[0];
	(void)p;
	if (mm) {
		spin_lock(&reg_lock);
		vw_rec_drop_mm(mm);
		spin_unlock(&reg_lock);
	}
	return 0;
}

static int vw_reg_one(struct kprobe *kp, const char *sym, kprobe_pre_handler_t h)
{
	unsigned long a = kln(sym);

	if (!a)
		return -ENOENT;
	memset(kp, 0, sizeof(*kp));
	kp->addr = (kprobe_opcode_t *)a;
	kp->pre_handler = h;
	return register_kprobe(kp);
}

static int kr_attach(void)
{
	int rc;

	if (attached)
		return 0;
	rc = register_kretprobe(&krp);
	if (rc) {
		atomic_long_inc(&patch_errors);
		pr_err("vma_wrap: register_kretprobe failed rc=%d\n", rc);
		return rc;
	}
	reg_munmap = vw_reg_one(&kp_munmap, "__do_munmap", h_munmap) == 0;
	reg_mprotect = vw_reg_one(&kp_mprotect, "do_mprotect_pkey", h_mprotect) == 0;
	{
		unsigned long ma = kln("__arm64_sys_mremap");

		if (!ma || register_kretprobe(&mrkrp)) {
			pr_err("vma_wrap: __arm64_sys_mremap kretprobe failed\n");
			unregister_kretprobe(&krp);
			if (reg_munmap) { unregister_kprobe(&kp_munmap); reg_munmap = 0; }
			if (reg_mprotect) { unregister_kprobe(&kp_mprotect); reg_mprotect = 0; }
			atomic_long_inc(&patch_errors);
			return -ENOENT;
		}
		reg_mremap = 1;
	}
	reg_brk = vw_reg_one(&kp_brk, "do_brk_flags", h_brk) == 0;
	reg_exitmm = vw_reg_one(&kp_exitmm, "exit_mmap", h_exitmm) == 0;
	attached = 1;
	return 0;
}

static void vw_unreg_all(void)
{
	if (reg_munmap) { unregister_kprobe(&kp_munmap); reg_munmap = 0; }
	if (reg_mprotect) { unregister_kprobe(&kp_mprotect); reg_mprotect = 0; }
	if (reg_mremap) { unregister_kretprobe(&mrkrp); reg_mremap = 0; }
	if (reg_brk) { unregister_kprobe(&kp_brk); reg_brk = 0; }
	if (reg_exitmm) { unregister_kprobe(&kp_exitmm); reg_exitmm = 0; }
}

static int kr_detach(void)
{
	if (!attached)
		return 0;
	vw_unreg_all();
	unregister_kretprobe(&krp);
	attached = 0;
	return 0;
}

static ssize_t w_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	struct vw_buf s;
	unsigned int i, shown = 0;
	unsigned long nmm = 0, nrec = 0, fl;
	(void)f;
	s.p = s.b; s.end = s.b + sizeof(s.b) - 1; *s.p = 0;
	sb_s(&s, "vma_wrap attached="); sb_d(&s, READ_ONCE(attached));
	sb_s(&s, " wraps="); sb_d(&s, (long)atomic_long_read(&wrap_calls));
	sb_s(&s, " errors="); sb_d(&s, (long)atomic_long_read(&patch_errors));
	sb_s(&s, " target="); sb_h(&s, (unsigned long)krp.kp.addr);
	sb_s(&s, "\nallow_patch="); sb_d(&s, allow_patch);
	sb_s(&s, " entry=kretprobe(do_mmap)\n");
	sb_s(&s, "hooks=mmap=1 munmap="); sb_d(&s, reg_munmap);
	sb_s(&s, " mprotect="); sb_d(&s, reg_mprotect);
	sb_s(&s, " mremap="); sb_d(&s, reg_mremap);
	sb_s(&s, " brk="); sb_d(&s, reg_brk);
	sb_s(&s, " exit="); sb_d(&s, reg_exitmm);
	spin_lock_irqsave(&reg_lock, fl);
	for (i = 0; i < VW_MM_SLOTS; i++) {
		if (vw_mms[i].mm) {
			nmm++;
			nrec += vw_mms[i].n;
		}
	}
	spin_unlock_irqrestore(&reg_lock, fl);
	sb_s(&s, "\nmmreg mms="); sb_d(&s, (long)nmm);
	sb_s(&s, " intervals="); sb_d(&s, (long)nrec);
	sb_s(&s, " ins="); sb_d(&s, (long)atomic_long_read(&c_ins));
	sb_s(&s, " mergeL="); sb_d(&s, (long)atomic_long_read(&c_mergeL));
	sb_s(&s, " mergeR="); sb_d(&s, (long)atomic_long_read(&c_mergeR));
	sb_s(&s, " mergeB="); sb_d(&s, (long)atomic_long_read(&c_mergeB));
	sb_s(&s, " splits="); sb_d(&s, (long)atomic_long_read(&c_splits));
	sb_s(&s, " trims="); sb_d(&s, (long)atomic_long_read(&c_trims));
	sb_s(&s, " removes="); sb_d(&s, (long)atomic_long_read(&c_removes));
	sb_s(&s, " modifys="); sb_d(&s, (long)atomic_long_read(&c_modifys));
	sb_s(&s, " mremaps="); sb_d(&s, (long)atomic_long_read(&c_mremaps));
	sb_s(&s, " brks="); sb_d(&s, (long)atomic_long_read(&c_brks));
	sb_s(&s, " drops="); sb_d(&s, (long)atomic_long_read(&c_drops));
	sb_s(&s, " fulldrops="); sb_d(&s, (long)atomic_long_read(&c_fulldrops));
	sb_s(&s, " mremap_hits="); sb_d(&s, (long)atomic_long_read(&c_mremap_hits));
	sb_s(&s, "\nshadow (most recent first):\n");
	for (i = 0; i < SHADOW_N && shown < 8; i++) {
		unsigned int idx = (atomic_read(&shadow_next) + SHADOW_N - 1 - i) % SHADOW_N;
		struct shadow_vma e, e2;
		unsigned int s1, s2;
		s1 = READ_ONCE(shadow[idx].seq);
		if (s1 & 1)
			continue;
		smp_rmb();
		memcpy(&e, &shadow[idx], sizeof(e));
		smp_rmb();
		s2 = READ_ONCE(shadow[idx].seq);
		if (s1 != s2)
			continue;
		e2 = e;
		if (!e2.len && !e2.addr && !e2.ret)
			continue;
		sb_s(&s, " pid="); sb_d(&s, e2.pid);
		sb_s(&s, " comm="); sb_s(&s, e2.comm[0] ? e2.comm : "?");
		sb_s(&s, " addr="); sb_h(&s, e2.addr);
		sb_s(&s, " len="); sb_d(&s, (long)e2.len);
		sb_s(&s, " prot="); sb_d(&s, (long)e2.prot);
		sb_s(&s, " flags="); sb_h(&s, e2.flags);
		sb_s(&s, " ret="); sb_h(&s, e2.ret);
		sb_s(&s, "\n");
		shown++;
	}
	sb_s(&s, "write 1=attach 0=detach\n");
	if (!k_srb) return -EIO;
	return k_srb(buf, len, off, s.b, (size_t)(s.p - s.b));
}

static ssize_t w_write(struct file *f, const char __user *ubuf, size_t len, loff_t *pp)
{
	char tmp[8]; long n; int rc;
	(void)f;
	if (!k_swb) return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0) return n;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	mutex_lock(&vw_mutex);
	if (tmp[0] == '1') {
		if (!allow_patch) { mutex_unlock(&vw_mutex); return -EPERM; }
		rc = kr_attach();
		mutex_unlock(&vw_mutex);
		if (rc)
			return rc;
	} else if (tmp[0] == '0') {
		kr_detach();
		spin_lock(&reg_lock);
		vw_rec_reset();
		spin_unlock(&reg_lock);
		atomic_long_set(&wrap_calls, 0);
		atomic_set(&shadow_next, 0);
		memset(shadow, 0, sizeof(shadow));
		mutex_unlock(&vw_mutex);
	} else {
		mutex_unlock(&vw_mutex);
	}
	return (ssize_t)len;
}

static const struct proc_ops w_pops = { .proc_read = w_read, .proc_write = w_write };

static int __init vw_init(void)
{
	proc_create_fn pcreate;
	unsigned long a;
	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) { pr_err("vma_wrap: no kallsyms_lookup_name\n"); return -ENOENT; }
	k_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");
	a = kln("do_mmap");
	if (!a) {
		pr_err("vma_wrap: do_mmap unresolved\n");
		return -ENOENT;
	}
	memset(&krp, 0, sizeof(krp));
	krp.kp.addr = (kprobe_opcode_t *)a;
	krp.handler = kr_ret;
	krp.entry_handler = kr_entry;
	krp.data_size = sizeof(struct vw_pending);
	memset(&mrkrp, 0, sizeof(mrkrp));
	mrkrp.kp.addr = (kprobe_opcode_t *)kln("__arm64_sys_mremap");
	mrkrp.handler = mr_ret;
	mrkrp.entry_handler = mr_entry;
	mrkrp.data_size = sizeof(struct vw_mremap_pending);
	mrkrp.maxactive = 64;
	krp.maxactive = 128;
	if (pcreate && k_srb)
		pde = pcreate("vma_wrap", 0644, NULL, &w_pops);
	pr_err("vma_wrap: ready target=%px proc=%d attached=0 entry=kretprobe\n",
	       (void *)a, pde != NULL);
	return 0;
}

static void __exit vw_exit(void)
{
	mutex_lock(&vw_mutex);
	kr_detach();
	mutex_unlock(&vw_mutex);
	if (pde && k_remove) k_remove(pde);
	pr_err("vma_wrap: exit\n");
}

module_init(vw_init);
module_exit(vw_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-002 VMA lifecycle registry (7.4 mm/vma.c backport) + do_mmap shadow ring");
MODULE_AUTHOR("h2");
