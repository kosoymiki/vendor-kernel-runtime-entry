/* ktramp_policy.h — pure, kernel-independent policy helpers for ktramp.
 *
 * Extracted so the exact code the module runs can be unit-tested in
 * userspace (tests/test_policy.c) without a kernel build or QEMU:
 *   - folio head normalization (compound tail -> head)
 *   - page->generation shadow table (eviction/refault distance)
 *   - scan-count policy branches (refault distance / generation)
 *
 * No kernel headers, no globals. Callers pass their own arrays.
 */
#ifndef KTRAMP_POLICY_H
#define KTRAMP_POLICY_H

/* page->compound_head on this kernel is at offset 8; bit 0 set means the
 * value is (head + 1). See include/linux/page-flags.h:192. */
#define KT_COMPOUND_HEAD_OFF 8UL

static inline unsigned long kt_folio_head(unsigned long page,
					  unsigned long *heads)
{
	unsigned long h;

	if (!page)
		return 0;
	h = *(volatile unsigned long *)(page + KT_COMPOUND_HEAD_OFF);
	if (h & 1UL) {
		if (heads)
			(*heads)++;
		return h - 1UL;
	}
	return page;
}

/* Shadow table: page -> generation. A zero generation means "no entry". */
static inline void kt_ev_store(unsigned long *epage, unsigned long *egen,
			       unsigned long n, unsigned long page,
			       unsigned long gen)
{
	unsigned long idx;

	if (!n)
		return;
	idx = (page >> 12) & (n - 1);
	epage[idx] = page;
	egen[idx] = gen;
}

static inline unsigned long kt_ev_load(const unsigned long *epage,
				       const unsigned long *egen,
				       unsigned long n, unsigned long page)
{
	unsigned long idx;

	if (!n)
		return 0;
	idx = (page >> 12) & (n - 1);
	if (epage[idx] == page)
		return egen[idx];
	return 0;
}

/* Kernel shadow timestamp (mm/workingset.c pack_shadow/unpack_shadow):
 * xa_mk_value() stores (value << 1) | 1 and xa_to_value() returns
 * (entry >> 1), so the value starts one bit above the raw pointer:
 *   entry      = xa_to_value(shadow)          = shadow >> 1
 *   workingset = entry & 1; entry >>= 1;      = shadow >> 2
 *   node       = entry & ((1<<NODES_SHIFT)-1); entry >>= NODES_SHIFT; (0)
 *   memcgid    = entry & 0xffff; entry >>= 16;
 *   eviction   = entry << bucket_order;       = shadow >> 18 (bucket_order 0)
 * EVICTION_SHIFT = (64 - 63) + 1 + 0 + 16 = 18. */
#define KT_SHADOW_EVICTION_SHIFT 18UL

static inline unsigned long kt_shadow_eviction(unsigned long shadow)
{
	return shadow >> KT_SHADOW_EVICTION_SHIFT;
}

/* EVICTION_MASK = ~0UL >> EVICTION_SHIFT, EVICTION_SHIFT = 18 on this kernel
 * (BITS_PER_LONG 64, BITS_PER_XA_VALUE 63, NODES_SHIFT 0,
 *  MEM_CGROUP_ID_SHIFT 16) => 46 bits of timestamp. */
#define KT_EVICTION_MASK ((1UL << 46) - 1)

static inline unsigned long kt_refault_distance(unsigned long nonres,
						unsigned long eviction)
{
	return (nonres - eviction) & KT_EVICTION_MASK;
}

/* Adaptive min_ttl analogue: raise the window when refaults dominate
 * evictions (thrashing), lower it when they do not. Range [2,4]. */
static inline unsigned long kt_ttl_step(unsigned long ev, unsigned long rf,
					unsigned long ttl)
{
	unsigned long thrash = ev ? (rf * 100 / ev) : 0;

	if (!ttl)
		ttl = 2;
	if (thrash > 50 && ttl < 4)
		ttl++;
	else if (thrash < 10 && ttl > 2)
		ttl--;
	return ttl;
}

/* Refault distance bucket: 0 = no entry, 1 = 1..32, 2 = 33..256, 3 = >256. */
static inline int kt_dist_bucket(unsigned long dist)
{
	if (!dist)
		return 0;
	if (dist <= 32)
		return 1;
	if (dist <= 256)
		return 2;
	return 3;
}

/* Scan-count policy.
 *   d     = last refault distance recorded for this lruvec (0 = none),
 *           from the kernel shadow timestamp and nonresident_age
 *   gen   = per-memcg (or per-lruvec fallback) generation parity
 *   swap  = anon pages are reclaimable (nr_swap_pages > 0)
 *
 * Branches (branch out-param, for counters):
 *   1: refault would activate (d <= 32)  -> zero file scan
 *   2: refault, larger distance          -> halve file scan
 *   3: generation odd                    -> zero anon scan
 *   4: generation even                   -> halve file scan
 *   5: no swap                           -> zero anon scan (unreclaimable)
 *
 * MGLRU's can_swap check: without swap, scanning anon is wasted work, so the
 * no-swap branch wins over refault/generation.
 */
static inline void kt_policy_nr(unsigned long *n, unsigned long d, int has_d,
				unsigned long d_small, int gen,
				int swap, unsigned long young, unsigned long cold,
				unsigned long age_old, unsigned long age_all,
				int *branch)
{
	unsigned long yc = young + cold;
	unsigned long young_pct = yc ? (young * 100 / yc) : 0;
	unsigned long old_pct = age_all ? (age_old * 100 / age_all) : 0;
	int b;

	if (has_d) {
		if (d <= (d_small ? d_small : 32)) {
			n[2] = 0;
			n[3] = 0;
			b = 1;
		} else {
			n[2] /= 2;
			n[3] /= 2;
			b = 2;
		}
	} else if (yc && young_pct > 60) {
		/* Young working set dominates: protect it, scan file less. */
		n[2] /= 2;
		n[3] /= 2;
		b = 6;
	} else if (yc && young_pct < 20) {
		/* Cold pages dominate: keep full scan (evict oldest first). */
		b = 7;
	} else if (age_all && old_pct > 70) {
		/* Evictions are old pages: full scan. */
		b = 8;
	} else if (age_all && old_pct < 30) {
		/* Evictions are young pages: protect the working set. */
		n[2] /= 2;
		n[3] /= 2;
		b = 9;
	} else if (gen) {
		n[0] = 0;
		n[1] = 0;
		b = 3;
	} else {
		n[2] /= 2;
		n[3] /= 2;
		b = 4;
	}
	/* can_swap only gates anon scanning; it never overrides the file policy
	 * above. Without swap the kernel already zeroes anon counts. */
	if (!swap) {
		n[0] = 0;
		n[1] = 0;
	}
	/* Exactly one assignment, on every path: no path leaves the out-param
	 * unwritten (that shape produced a UBSAN trap in the a10/a80 build). */
	*branch = b;
}

/* -------------------------------------------------------------------------
 * 7.4 lru_gen decision core (semantic port; Stage N).
 *
 * Source: linux-7.4 mm/vmscan.c (inc_min_seq:4053, try_to_inc_min_seq:4137,
 * inc_max_seq:4187, should_run_aging:5171, lruvec_is_reclaimable:4367),
 * include/linux/mmzone.h (MIN_NR_GENS=2, MAX_NR_GENS=4), mm/internal.h
 * (MAX_SWAPPINESS=200, SWAPPINESS_ANON_ONLY=201), include/linux/mm_inline.h
 * (lru_gen_from_seq:138), mm/workingset.c (lru_gen_test_recent:344).
 *
 * These helpers carry the generation-clock fields and the exact conditions;
 * ktramp_core.c feeds them from the reclaim hooks and applies the decisions.
 * ------------------------------------------------------------------------- */
#define KT_MAX_NR_GENS		4U
#define KT_MIN_NR_GENS		2U
#define KT_DEF_PRIORITY		12
#define KT_MAX_SWAPPINESS	200
#define KT_SWAPPINESS_ANON_ONLY	201
#define KT_ANON			0
#define KT_FILE			1

struct kt_lru_gen {
	unsigned long max_seq;
	unsigned long min_seq[2];
	unsigned long timestamps[KT_MAX_NR_GENS];
	unsigned long nr_pages[KT_MAX_NR_GENS][2];
	unsigned long aged;		/* inc_max_seq successes */
	unsigned long min_inc;		/* min_seq advances */
};

/* lru_gen_from_seq(): seq % MAX_NR_GENS (mm_inline.h:138). */
static inline int kt_gen_from_seq(unsigned long seq)
{
	return (int)(seq % KT_MAX_NR_GENS);
}

/* get_nr_gens(): max_seq - min_seq + 1 (vmscan.c:2904). */
static inline int kt_nr_gens(unsigned long max_seq, unsigned long min_seq)
{
	return (int)(max_seq - min_seq) + 1;
}

/* evictable_min_seq(min_seq, swappiness) (vmscan.c:2851 + min_type/max_type):
 * swappiness 0 = file only, >= SWAPPINESS_ANON_ONLY = anon only, else min. */
static inline unsigned long kt_evictable_min_seq(unsigned long min_anon,
						 unsigned long min_file,
						 int swappiness)
{
	if (!swappiness)
		return min_file;
	if (swappiness >= KT_SWAPPINESS_ANON_ONLY)
		return min_anon;
	return min_anon < min_file ? min_anon : min_file;
}

/* should_run_aging() (vmscan.c:5171). */
static inline int kt_should_run_aging(unsigned long min_anon,
				      unsigned long min_file,
				      unsigned long max_seq,
				      int swappiness, int priority)
{
	unsigned long ms = kt_evictable_min_seq(min_anon, min_file, swappiness);

	/* have to run aging, since eviction is not possible anymore */
	if (ms + KT_MIN_NR_GENS > max_seq)
		return 1;
	/* try to avoid aging, do gentle reclaim at the default priority */
	if (priority == KT_DEF_PRIORITY)
		return 0;
	/* better to run aging even though eviction is still possible */
	return ms + KT_MIN_NR_GENS == max_seq;
}

/* lru_gen_init_lruvec() (vmscan.c:6095): max_seq = MIN_NR_GENS + 1,
 * timestamps[] = now, min_seq[] zero-initialised. */
static inline void kt_lru_gen_init(struct kt_lru_gen *g, unsigned long now)
{
	int i, t;

	g->max_seq = KT_MIN_NR_GENS + 1;
	for (t = 0; t < 2; t++)
		g->min_seq[t] = 0;
	for (i = 0; i < (int)KT_MAX_NR_GENS; i++) {
		g->timestamps[i] = now;
		g->nr_pages[i][0] = 0;
		g->nr_pages[i][1] = 0;
	}
	g->aged = 0;
	g->min_inc = 0;
}

/* inc_min_seq() (vmscan.c:4053): when a type already holds MAX_NR_GENS
 * generations, the oldest generation is appended to the next one so the
 * window can advance. Type-specific swappiness skips match the 7.4 code. */
static inline int kt_lru_gen_inc_min_seq(struct kt_lru_gen *g, int type,
					 int swappiness)
{
	int old_gen, target_gen;

	if (type && swappiness == KT_SWAPPINESS_ANON_ONLY)
		goto done;
	if (!type && !swappiness)
		goto done;
	old_gen = kt_gen_from_seq(g->min_seq[type]);
	target_gen = (old_gen + 1) % (int)KT_MAX_NR_GENS;
	g->nr_pages[target_gen][type] += g->nr_pages[old_gen][type];
	g->nr_pages[old_gen][type] = 0;
done:
	g->min_seq[type]++;
	g->min_inc++;
	return 1;
}

/* try_to_inc_min_seq() (vmscan.c:4137): advance over empty oldest
 * generations, then enforce the anon/file coupling window
 * (min_seq[type] <= max_seq - MIN_NR_GENS). */
static inline void kt_lru_gen_try_inc_min_seq(struct kt_lru_gen *g,
					      int swappiness)
{
	unsigned long min[2] = { g->min_seq[0], g->min_seq[1] };
	int types[2], n = 0, i, seq_inc = 0;

	if (!swappiness) {
		types[n++] = KT_FILE;
	} else if (swappiness >= KT_SWAPPINESS_ANON_ONLY) {
		types[n++] = KT_ANON;
	} else {
		types[n++] = KT_ANON;
		types[n++] = KT_FILE;
	}
	for (i = 0; i < n; i++) {
		int type = types[i];

		while (min[type] + KT_MIN_NR_GENS <= g->max_seq) {
			int gen = kt_gen_from_seq(min[type]);

			if (g->nr_pages[gen][type])
				break;
			min[type]++;
			seq_inc = 1;
		}
	}
	if (!seq_inc)
		return;
	if (swappiness && swappiness <= KT_MAX_SWAPPINESS) {
		unsigned long seq = g->max_seq - KT_MIN_NR_GENS;

		if (min[KT_ANON] > seq && min[KT_FILE] < seq)
			min[KT_ANON] = seq;
		else if (min[KT_FILE] > seq && min[KT_ANON] < seq)
			min[KT_FILE] = seq;
	}
	for (i = 0; i < 2; i++) {
		if (min[i] > g->min_seq[i]) {
			g->min_seq[i] = min[i];
			g->min_inc++;
		}
	}
}

/* inc_max_seq() (vmscan.c:4187): make room for each type that is already at
 * MAX_NR_GENS, stamp the new generation and advance max_seq. */
static inline int kt_lru_gen_inc_max_seq(struct kt_lru_gen *g,
					 unsigned long seq, int swappiness,
					 unsigned long now)
{
	int type;

	if (seq < g->max_seq)
		return 0;
	if (seq != g->max_seq)
		return 0;
	for (type = 0; type < 2; type++) {
		if (kt_nr_gens(g->max_seq, g->min_seq[type]) != (int)KT_MAX_NR_GENS)
			continue;
		kt_lru_gen_inc_min_seq(g, type, swappiness);
	}
	g->timestamps[kt_gen_from_seq(g->max_seq + 1)] = now;
	g->max_seq++;
	g->aged++;
	return 1;
}

/* lru_gen_test_recent() (mm/workingset.c:344): the eviction token is
 * min_seq << LRU_REFS_WIDTH, so the comparison is the generation distance
 * abs_diff(max_seq, evict_seq) < MAX_NR_GENS. */
static inline int kt_gen_recent(unsigned long max_seq, unsigned long evict_seq)
{
	unsigned long d = max_seq > evict_seq ? max_seq - evict_seq
					      : evict_seq - max_seq;

	return d < KT_MAX_NR_GENS;
}

/* lruvec_is_reclaimable() (vmscan.c:4367): the oldest evictable generation is
 * old enough (birth + min_ttl passed, wrap-safe jiffies comparison). */
static inline int kt_lruvec_is_reclaimable(const struct kt_lru_gen *g,
					   int swappiness, unsigned long now,
					   unsigned long min_ttl)
{
	unsigned long seq = kt_evictable_min_seq(g->min_seq[0], g->min_seq[1],
						 swappiness);
	unsigned long birth = g->timestamps[kt_gen_from_seq(seq)];

	return (long)(now - (birth + min_ttl)) > 0;
}

#endif /* KTRAMP_POLICY_H */
