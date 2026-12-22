/* test_policy.c — userspace unit tests for ktramp_policy.h.
 *
 * Build/run on device (Termux):
 *   clang -O2 -Wall -Wextra -o test_policy tests/test_policy.c && ./test_policy
 *
 * These test the exact inline helpers the kernel module executes, with
 * synthetic memory standing in for struct page (compound_head at offset 8).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../ktramp_policy.h"

static int fails;

#define CHECK(cond, msg) do { \
	if (cond) { printf("PASS %s\n", msg); } \
	else { printf("FAIL %s\n", msg); fails++; } \
} while (0)

/* 16-byte fake struct page: only compound_head (offset 8) is used. */
static unsigned long *fake_page(unsigned long compound_head)
{
	unsigned long *p = calloc(4, sizeof(unsigned long));

	p[1] = compound_head;	/* offset 8 */
	return p;
}

static void test_folio(void)
{
	unsigned long *p = fake_page(0);
	unsigned long *tail = fake_page((unsigned long)p | 1UL);
	unsigned long heads = 0;

	CHECK(kt_folio_head(0, &heads) == 0 && heads == 0,
	      "folio: null page -> 0");
	CHECK(kt_folio_head((unsigned long)p, &heads) == (unsigned long)p &&
	      heads == 0, "folio: base page unchanged, heads=0");
	CHECK(kt_folio_head((unsigned long)tail, &heads) == (unsigned long)p &&
	      heads == 1, "folio: compound tail -> head, heads=1");
	free(p);
	free(tail);
}

static void test_eviction(void)
{
	enum { N = 8 };
	unsigned long epage[N], egen[N];
	unsigned long p1 = 0x100000, p2 = p1 + N * 4096UL;	/* same index */
	unsigned long p3 = 0x200000;

	memset(epage, 0, sizeof(epage));
	memset(egen, 0, sizeof(egen));

	CHECK(kt_ev_load(epage, egen, N, p1) == 0,
	      "evict: empty table -> 0");
	kt_ev_store(epage, egen, N, p1, 5);
	CHECK(kt_ev_load(epage, egen, N, p1) == 5,
	      "evict: stored generation read back");
	CHECK(kt_ev_load(epage, egen, N, p2) == 0,
	      "evict: index collision -> miss (page compare)");
	kt_ev_store(epage, egen, N, p2, 7);
	CHECK(kt_ev_load(epage, egen, N, p1) == 0 &&
	      kt_ev_load(epage, egen, N, p2) == 7,
	      "evict: overwrite replaces entry");
	kt_ev_store(epage, egen, N, p3, 9);
	CHECK(kt_ev_load(epage, egen, N, p3) == 9,
	      "evict: distinct page stored");
	CHECK(kt_ev_load(epage, egen, 0, p3) == 0,
	      "evict: n=0 -> 0 (no div by zero)");
	kt_ev_store(epage, egen, 0, p3, 9);	/* must not crash */
}

static void test_shadow(void)
{
	unsigned long ev = 123456UL;
	/* 5.10 pack_shadow + xa_mk_value: eviction << 16 | memcgid,
	 * << 1 | workingset, then (value << 1) | 1 -> eviction << 18. */
	unsigned long shadow = ((((ev << 16) | 2UL) << 1) | 1UL) << 1 | 1UL;

	CHECK(kt_shadow_eviction(shadow) == ev,
	      "shadow: eviction timestamp unpacked (>>18: xa_to_value >>1, workingset +1, memcgid 16)");
	CHECK(kt_shadow_eviction(0) == 0, "shadow: zero -> 0");
	CHECK(kt_refault_distance(1000, 900) == 100,
	      "distance: nonres-eviction");
	CHECK(kt_refault_distance(0, 1) == KT_EVICTION_MASK,
	      "distance: wraps inside 46-bit mask");
	CHECK(kt_refault_distance(5, 5) == 0, "distance: equal -> 0");
}

static void test_ttl(void)
{
	CHECK(kt_ttl_step(100, 60, 2) == 3, "ttl: thrash >50% raises window");
	CHECK(kt_ttl_step(100, 5, 4) == 3, "ttl: low thrash lowers window");
	CHECK(kt_ttl_step(100, 20, 2) == 2, "ttl: mid thrash keeps window");
	CHECK(kt_ttl_step(0, 0, 0) == 2, "ttl: no evictions -> default 2");
	CHECK(kt_ttl_step(100, 90, 4) == 4, "ttl: saturated at 4");
}

static void test_buckets(void)
{
	CHECK(kt_dist_bucket(0) == 0, "bucket: 0 -> 0 (no entry)");
	CHECK(kt_dist_bucket(1) == 1, "bucket: 1 -> 1");
	CHECK(kt_dist_bucket(32) == 1, "bucket: 32 -> 1");
	CHECK(kt_dist_bucket(33) == 2, "bucket: 33 -> 2");
	CHECK(kt_dist_bucket(256) == 2, "bucket: 256 -> 2");
	CHECK(kt_dist_bucket(257) == 3, "bucket: 257 -> 3");
}

static void test_policy(void)
{
	unsigned long n[4];
	int br;

	n[0] = 10; n[1] = 20; n[2] = 30; n[3] = 40;
	kt_policy_nr(n, 5, 1, 32, 0, 1, 0, 0, 0, 0, &br);
	CHECK(br == 1 && n[2] == 0 && n[3] == 0 && n[0] == 10 && n[1] == 20,
	      "policy: refault d<=32 zeroes file, keeps anon (branch 1)");

	n[0] = 10; n[1] = 20; n[2] = 30; n[3] = 40;
	kt_policy_nr(n, 100, 1, 32, 0, 1, 0, 0, 0, 0, &br);
	CHECK(br == 2 && n[2] == 15 && n[3] == 20 && n[0] == 10 && n[1] == 20,
	      "policy: refault d>32 halves file (branch 2)");

	n[0] = 10; n[1] = 20; n[2] = 30; n[3] = 40;
	kt_policy_nr(n, 0, 1, 32, 0, 1, 0, 0, 0, 0, &br);
	CHECK(br == 1 && n[2] == 0 && n[3] == 0,
	      "policy: measured distance 0 is a real refault (branch 1)");

	n[0] = 10; n[1] = 20; n[2] = 30; n[3] = 40;
	kt_policy_nr(n, 0, 0, 32, 1, 1, 0, 0, 0, 0, &br);
	CHECK(br == 3 && n[0] == 0 && n[1] == 0 && n[2] == 30 && n[3] == 40,
	      "policy: odd generation zeroes anon (branch 3)");

	n[0] = 10; n[1] = 20; n[2] = 30; n[3] = 40;
	kt_policy_nr(n, 0, 0, 32, 0, 1, 0, 0, 0, 0, &br);
	CHECK(br == 4 && n[2] == 15 && n[3] == 20 && n[0] == 10 && n[1] == 20,
	      "policy: even generation halves file (branch 4)");

	n[0] = 10; n[1] = 20; n[2] = 30; n[3] = 40;
	kt_policy_nr(n, 0, 0, 32, 0, 1, 80, 20, 0, 0, &br);
	CHECK(br == 6 && n[2] == 15 && n[3] == 20 && n[0] == 10 && n[1] == 20,
	      "policy: young working set >60% halves file (branch 6)");

	n[0] = 10; n[1] = 20; n[2] = 30; n[3] = 40;
	kt_policy_nr(n, 0, 0, 32, 0, 1, 10, 90, 0, 0, &br);
	CHECK(br == 7 && n[2] == 30 && n[3] == 40 && n[0] == 10 && n[1] == 20,
	      "policy: cold pages dominate -> full scan (branch 7)");

	n[0] = 10; n[1] = 20; n[2] = 30; n[3] = 40;
	kt_policy_nr(n, 40, 1, 64, 0, 1, 0, 0, 0, 0, &br);
	CHECK(br == 1 && n[2] == 0 && n[3] == 0,
	      "policy: window-scaled threshold d=40 <= 64 zeroes file");

	n[0] = 10; n[1] = 20; n[2] = 30; n[3] = 40;
	kt_policy_nr(n, 70, 1, 64, 0, 1, 0, 0, 0, 0, &br);
	CHECK(br == 2 && n[2] == 15 && n[3] == 20,
	      "policy: d=70 > window 64 halves file");

	n[0] = 10; n[1] = 20; n[2] = 30; n[3] = 40;
	kt_policy_nr(n, 0, 0, 32, 0, 1, 40, 60, 0, 0, &br);
	CHECK(br == 4 && n[2] == 15 && n[3] == 20,
	      "policy: mixed working set falls back to generation branch");

	n[0] = 10; n[1] = 20; n[2] = 30; n[3] = 40;
	kt_policy_nr(n, 0, 0, 32, 0, 1, 40, 60, 80, 100, &br);
	CHECK(br == 8 && n[2] == 30 && n[3] == 40,
	      "policy: old evictions >70% -> full scan (branch 8)");

	n[0] = 10; n[1] = 20; n[2] = 30; n[3] = 40;
	kt_policy_nr(n, 0, 0, 32, 0, 1, 40, 60, 10, 100, &br);
	CHECK(br == 9 && n[2] == 15 && n[3] == 20,
	      "policy: young evictions <30% old -> halve file (branch 9)");

	n[0] = 10; n[1] = 20; n[2] = 30; n[3] = 40;
	kt_policy_nr(n, 5, 1, 32, 0, 0, 0, 0, 0, 0, &br);
	CHECK(br == 1 && n[0] == 0 && n[1] == 0 && n[2] == 0 && n[3] == 0,
	      "policy: no swap does not override refault branch, zeroes anon");

	n[0] = 10; n[1] = 20; n[2] = 30; n[3] = 40;
	kt_policy_nr(n, 0, 0, 32, 0, 0, 0, 0, 0, 0, &br);
	CHECK(br == 4 && n[0] == 0 && n[1] == 0 && n[2] == 15 && n[3] == 20,
	      "policy: no swap keeps file branch (halve), zeroes anon");
}

static void test_semantic(void)
{
	struct kt_lru_gen g;
	int i, ok;

	ok = 1;
	for (i = 0; i < 8; i++)
		if (kt_gen_from_seq((unsigned long)i) != (i & 3))
			ok = 0;
	CHECK(ok, "sem: lru_gen_from_seq = seq % 4");

	CHECK(kt_nr_gens(3, 0) == 4 && kt_nr_gens(5, 2) == 4 &&
	      kt_nr_gens(5, 4) == 2, "sem: get_nr_gens = max - min + 1");

	CHECK(kt_evictable_min_seq(3, 5, 0) == 5,
	      "sem: swappiness 0 -> file min_seq");
	CHECK(kt_evictable_min_seq(3, 5, KT_SWAPPINESS_ANON_ONLY) == 3,
	      "sem: SWAPPINESS_ANON_ONLY -> anon min_seq");
	CHECK(kt_evictable_min_seq(3, 5, 60) == 3 &&
	      kt_evictable_min_seq(7, 5, 60) == 5,
	      "sem: 0 < swappiness <= MAX -> min(anon, file)");

	kt_lru_gen_init(&g, 100);
	CHECK(g.max_seq == KT_MIN_NR_GENS + 1 && g.min_seq[0] == 0 &&
	      g.min_seq[1] == 0 && g.timestamps[0] == 100 &&
	      g.timestamps[3] == 100 && g.aged == 0,
	      "sem: init max_seq=MIN+1, min_seq=0, timestamps=now");
	CHECK(kt_nr_gens(g.max_seq, g.min_seq[0]) == 4,
	      "sem: init window is MAX_NR_GENS");

	/* should_run_aging (vmscan.c:5171) */
	CHECK(kt_should_run_aging(0, 0, 4, 60, KT_DEF_PRIORITY) == 0,
	      "sem: aging deferred at DEF_PRIORITY when eviction possible");
	CHECK(kt_should_run_aging(0, 0, 4, 60, 11) == 0,
	      "sem: min+MIN < max -> no aging at lower priority");
	CHECK(kt_should_run_aging(2, 2, 4, 60, KT_DEF_PRIORITY) == 0 &&
	      kt_should_run_aging(2, 2, 4, 60, 11) == 1,
	      "sem: min+MIN == max -> aging only below DEF_PRIORITY");
	CHECK(kt_should_run_aging(3, 3, 4, 60, KT_DEF_PRIORITY) == 1,
	      "sem: min+MIN > max -> aging mandatory (eviction impossible)");
	CHECK(kt_should_run_aging(0, 2, 4, 0, KT_DEF_PRIORITY) == 0 &&
	      kt_should_run_aging(0, 2, 4, 0, 11) == 1,
	      "sem: swappiness 0 uses file min_seq");

	/* inc_max_seq (vmscan.c:4187): full window -> inc_min_seq first */
	kt_lru_gen_init(&g, 100);
	g.nr_pages[kt_gen_from_seq(0)][KT_ANON] = 0;
	CHECK(kt_lru_gen_inc_max_seq(&g, 3, 60, 250) == 1 &&
	      g.max_seq == 4 && g.min_seq[0] == 1 && g.min_seq[1] == 1 &&
	      g.aged == 1 && g.timestamps[kt_gen_from_seq(4)] == 250,
	      "sem: inc_max_seq makes room then stamps next gen");
	CHECK(kt_lru_gen_inc_max_seq(&g, 3, 60, 251) == 0 && g.max_seq == 4,
	      "sem: stale seq cannot advance max_seq");

	/* inc_min_seq moves the oldest generation count into the next one */
	kt_lru_gen_init(&g, 100);
	g.max_seq = 4; g.min_seq[KT_FILE] = 1;
	g.nr_pages[1][KT_FILE] = 7; g.nr_pages[2][KT_FILE] = 3;
	CHECK(kt_lru_gen_inc_min_seq(&g, KT_FILE, 60) == 1 &&
	      g.min_seq[KT_FILE] == 2 && g.nr_pages[2][KT_FILE] == 10 &&
	      g.nr_pages[1][KT_FILE] == 0,
	      "sem: inc_min_seq folds oldest gen into next (7.4 delta move)");
	kt_lru_gen_init(&g, 100);
	g.nr_pages[0][KT_ANON] = 9;
	kt_lru_gen_inc_min_seq(&g, KT_ANON, 0);
	CHECK(g.min_seq[KT_ANON] == 1 && g.nr_pages[0][KT_ANON] == 9,
	      "sem: inc_min_seq skips the move for anon at swappiness 0");

	/* try_to_inc_min_seq: empty oldest gen advances, bounds at MIN_NR_GENS,
	 * then anon/file coupling clamps to max_seq - MIN_NR_GENS. */
	kt_lru_gen_init(&g, 100);
	g.max_seq = 4; g.min_seq[KT_ANON] = 1; g.min_seq[KT_FILE] = 1;
	g.nr_pages[1][KT_FILE] = 5;	/* file oldest non-empty */
	/* anon gen1 (seq 1 -> gen 1) is empty -> min_anon advances 1 -> 3,
	 * then the coupling clamp pulls it back to max - MIN_NR_GENS = 2. */
	kt_lru_gen_try_inc_min_seq(&g, 60);
	CHECK(g.min_seq[KT_ANON] == 2 && g.min_seq[KT_FILE] == 1,
	      "sem: try_inc_min_seq advances empty gen + coupling clamp");
	kt_lru_gen_init(&g, 100);
	g.max_seq = 4; g.min_seq[KT_ANON] = 1; g.min_seq[KT_FILE] = 1;
	g.nr_pages[1][KT_FILE] = 5; g.nr_pages[1][KT_ANON] = 5;
	kt_lru_gen_try_inc_min_seq(&g, 60);
	CHECK(g.min_seq[KT_ANON] == 1 && g.min_seq[KT_FILE] == 1,
	      "sem: try_inc_min_seq leaves non-empty oldest gen alone");

	/* lru_gen_test_recent (workingset.c:344) */
	CHECK(kt_gen_recent(5, 2) == 1 && kt_gen_recent(5, 5) == 1,
	      "sem: recent when abs_diff(max_seq, evict_seq) < 4");
	CHECK(kt_gen_recent(5, 1) == 0 && kt_gen_recent(5, 9) == 0,
	      "sem: stale when generation distance >= MAX_NR_GENS");

	/* lruvec_is_reclaimable (vmscan.c:4367) */
	kt_lru_gen_init(&g, 100);
	CHECK(kt_lruvec_is_reclaimable(&g, 60, 149, 50) == 0 &&
	      kt_lruvec_is_reclaimable(&g, 60, 150, 50) == 0 &&
	      kt_lruvec_is_reclaimable(&g, 60, 151, 50) == 1,
	      "sem: reclaimable only after birth + min_ttl (strictly)");
	g.min_seq[KT_FILE] = 2; g.timestamps[kt_gen_from_seq(2)] = 400;
	CHECK(kt_lruvec_is_reclaimable(&g, 0, 430, 50) == 0 &&
	      kt_lruvec_is_reclaimable(&g, 60, 430, 50) == 1,
	      "sem: reclaimable uses evictable min_seq for swappiness");
}

int main(void)
{
	test_folio();
	test_eviction();
	test_shadow();
	test_ttl();
	test_buckets();
	test_policy();
	test_semantic();
	if (fails) {
		printf("RESULT FAIL %d\n", fails);
		return 1;
	}
	printf("RESULT PASS\n");
	return 0;
}
