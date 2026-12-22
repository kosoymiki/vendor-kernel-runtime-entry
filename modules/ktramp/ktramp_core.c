// ktramp: replace get_scan_count with a module wrapper via a copied-prologue
// trampoline. Proves full-function text replacement (not only return-path).
// QEMU 1 CPU uses aarch64_insn_patch_text_nosync; SMP needs stop_machine.
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/kallsyms.h>
#include <linux/delay.h>
#include <linux/atomic.h>
#include <linux/proc_fs.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/mmzone.h>
#include <linux/stddef.h>
#include <linux/tracepoint.h>
#include <linux/cpumask.h>
#include <linux/mutex.h>
#include "ktramp_policy.h"

void *memset(void *s,int c,size_t n){unsigned char*p=s;while(n--)*p++=(unsigned char)c;return s;}
typedef unsigned long (*kallsyms_fn)(const char*);
typedef void *(*alloc_fn)(unsigned long);
typedef int (*setx_fn)(unsigned long,int);
typedef void (*flush_fn)(unsigned long,unsigned long);
typedef int (*patch_fn)(void*,u32);
typedef int (*mpatch_fn)(void**,u32*,int);
typedef struct proc_dir_entry *(*pc_fn)(const char*,umode_t,struct proc_dir_entry*,const struct proc_ops*);
typedef void (*pr_fn)(struct proc_dir_entry*);
typedef long (*srb_fn)(void __user*,size_t,loff_t*,const void*,size_t);
typedef long (*swb_fn)(void*,size_t,loff_t*,const void __user*,size_t);
typedef int (*tpreg_fn)(struct tracepoint*,void*,void*);
typedef int (*tpunreg_fn)(struct tracepoint*,void*,void*);
typedef struct lruvec *(*ptl_fn)(struct page*, void*);

static unsigned long target;          /* get_scan_count */
static u32 orig0;
static void *tramp;
static void (*tramp_fn)(void*,void*,void*);
static unsigned long calls, refaults, patched, last_dist, dist_sum, sum_nr, nr_calls, policy_applied;
static int allow_patch;   /* explicit opt-in: without it /proc writes cannot patch kernel text */
static int allow_smp;     /* explicit opt-in: SMP text patch is refused unless set (default 0) */
module_param(allow_smp, int, 0644);
MODULE_PARM_DESC(allow_smp, "1 = allow text patch on SMP (QEMU-only probe; default 0 refuses)");
static DEFINE_MUTEX(kbuf_lock);
static int policy_on;
static int policy_mode;   /* 2 = Stage E/G/K policy, 3 = Stage L/M bloom+tiered+ttl floor */
module_param(allow_patch, int, 0644);
MODULE_PARM_DESC(allow_patch, "1 = allow /proc/ktramp writes to patch get_scan_count (default 0)");
static unsigned long cur_gen = 1, gen_tick;
#define LVN 256
static unsigned long lvkey[LVN], lvacc[LVN], lvgen[LVN], lvref[LVN], lvdist[LVN];
static unsigned long lvhas[LVN];	/* 1 once lvdist holds a real refault distance (d==0 is valid) */
static unsigned long lvyoung[LVN], lvcold[LVN], accesses, y20, c20, y40, c40;
static int cur_lv = -1;
#define EVN 8192
static unsigned long epage[EVN], egen[EVN];
static struct kprobe ekp = { .symbol_name = "workingset_eviction" };
static struct kprobe akp = { .symbol_name = "mark_page_accessed" };
static int ak_reg, ek_reg, rk_reg;
#define MGN 256
static unsigned long mgkey[MGN], mggen[MGN], mgref[MGN], mgscan[MGN];
static unsigned long mgseq[MGN], mgwin[MGN];   /* per-memcg scan-epoch clock */
static unsigned long mgev[MGN], mgttl[MGN], ev_age[MGN][4]; /* thrash + eviction age */
static unsigned long mgres[MGN][4], mgmin[MGN]; /* resident generation histogram + min_seq */
static unsigned long mgbloom[MGN][4];          /* per-generation hot-page bloom filter */
static unsigned long bloom_set, bloom_hit, bloom_miss, bloom_rot;
static unsigned long mg_ep_jif[MGN];           /* jiffies of the current scan epoch per memcg */
static unsigned long *jiffies_p;
static unsigned long min_ttl_ms = 1000;        /* MGLRU min_ttl floor (ms) */
static unsigned long ttl_floor_hits;
static unsigned long oob_mg, oob_lv;   /* index clamps that fired per domain (would have been UBSAN traps) */

/* Defensive index clamps: every per-memcg/per-lruvec array access goes through
 * these. A bad index is recorded and replaced instead of becoming an
 * out-of-bounds access (the vendor kernel turns UBSAN traps into a panic when
 * panic_on_oops=1). */
static inline int mg_idx(int i)
{
	if (i < 0 || i >= MGN) { oob_mg++; return 0; }
	return i;
}
static inline int lv_idx(int i)
{
	if (i < 0 || i >= LVN) { oob_lv++; return 0; }
	return i;
}
static inline int age_idx(unsigned long a)
{
	return a == 0 ? 0 : a == 1 ? 1 : a == 2 ? 2 : 3;
}
static atomic_t inflight = ATOMIC_INIT(0);   /* CPUs inside wrap/trampoline */
static unsigned long last_seq, last_win, last_ttl;
static int last_mgi = -1;
static unsigned long mgattr_exact, mgattr_fb, folio_heads, dist_hist[4], branch_hist[13];
static unsigned long snap_sum, snap_pol, snap_sum2, snap_pol2; /* fixed endpoints: calls 1..20 and 1..40 */
static void *cur_memcg;
static unsigned long tp_seq, last_tp_seq, last_kref;
static long *nr_swap_pages_p;
static ptl_fn page_to_lruvec_fn;
static void *contig_pgdat;
static unsigned long sum_anon, sum_file, sa20, sf20, sa40, sf40;
static unsigned long pre_total, pol_delta, pre20, d20, pre40, d40;
static unsigned long force_d;   /* fault injection: force refault distance */
static unsigned long force_young, force_cold; /* fault injection: force young/cold split */
static unsigned long force_ao, force_aa;     /* fault injection: force age split */
static unsigned long ev_hits, last_reuse_dist, last_ev, last_nonres, last_true_dist;
static unsigned long lvmemcg[LVN];
static tpreg_fn tp_reg; static tpunreg_fn tp_unreg; static void *tp_ptr; static int tp_attached;
static mpatch_fn mpatch;
static patch_fn do_patch;
static pr_fn k_remove; static srb_fn k_srb; static swb_fn k_swb;
static struct proc_dir_entry *kpde;
static char kbuf[1536]; static char *kp=kbuf,*kend=kbuf+sizeof(kbuf)-1;
static struct kprobe rkp = { .symbol_name = "workingset_refault" };

/* Stage N (M5 semantic port): the 7.4 lru_gen decision core per memcg.
 * One kt_lru_gen row (max_seq/min_seq/timestamps/nr_pages) fed from the
 * hooks; mode 4 advances the clock with the 7.4 should_run_aging /
 * inc_max_seq conditions, tags each access with its generation, records the
 * eviction token (min_seq) and tests recency in generations. */
static struct kt_lru_gen sem[MGN];
static unsigned char sem_ok[MGN];
static unsigned long sem_inits, sem_aged, sem_recent, sem_stale, sem_ttl_defer;
static unsigned long sem_last_max, sem_last_mina, sem_last_minf;
static int sem_last_recent;
static unsigned long eseq[EVN];   /* page -> semantic generation tag */
/* Eviction token table keyed by the shadow eviction timestamp (7.4 packs
 * min_seq into the shadow; on 5.10 the shadow carries the eviction timestamp
 * = lruvec->nonresident_age after workingset_age_nonresident()). */
#define ETOKN 8192
static unsigned long etokev[ETOKN];
static unsigned long etokseq[ETOKN];

static void sem_reset(void)
{
	int i;

	for (i = 0; i < MGN; i++) {
		sem_ok[i] = 0;
		sem[i].max_seq = 0;
		sem[i].min_seq[0] = 0;
		sem[i].min_seq[1] = 0;
	}
	sem_inits = sem_aged = sem_recent = sem_stale = sem_ttl_defer = 0;
	sem_last_max = sem_last_mina = sem_last_minf = 0;
	sem_last_recent = 0;
}
static inline int eseq_idx(unsigned long page)
{
	return (int)((page >> 12) & (EVN - 1));
}
static inline unsigned long eseq_load(unsigned long page)
{
	int i = eseq_idx(page);

	return (epage[i] == page) ? eseq[i] : 0;
}
static inline void eseq_store(unsigned long page, unsigned long seq)
{
	eseq[eseq_idx(page)] = seq;
}
static inline void etokev_store(unsigned long ev, unsigned long seq)
{
	unsigned long idx = ev & (ETOKN - 1);

	etokev[idx] = ev;
	etokseq[idx] = seq;
}
static inline int etokev_load(unsigned long ev, unsigned long *seq)
{
	unsigned long idx = ev & (ETOKN - 1);

	if (etokev[idx] == ev) {
		*seq = etokseq[idx];
		return 1;
	}
	return 0;
}

static void putc(char c){if(kp<kend)*kp++=c;*kp=0;}
static void put(const char*s){while(*s)putc(*s++);}
static void puthex(unsigned long v){int sh,st=0;put("0x");for(sh=(int)(sizeof(unsigned long)*8)-4;sh>=0;sh-=4){unsigned n=(unsigned)((v>>sh)&0xf);char c=n<10?(char)('0'+n):(char)('a'+n-10);if(!st&&c=='0'&&sh)continue;st=1;putc(c);}}
static void putdec(long v){unsigned long u=v<0?(unsigned long)-v:(unsigned long)v,d=1;if(v<0)putc('-');while(u/d>=10)d*=10;while(d){putc((char)('0'+(u/d)%10));d/=10;}}

static int lv_touch(void *lv)
{
	unsigned long key=(unsigned long)lv, idx=(key>>4)&(LVN-1), i;
	for(i=0;i<LVN;i++){unsigned long j=(idx+i)&(LVN-1);
		if(*(lvkey+j)==key||*(lvkey+j)==0){
			*(lvkey+j)=key; (*(lvacc+j))++;
			if((*(lvacc+j)&63)==0){ (*(lvgen+j))++; cur_gen++; }
			return (int)j;
		}}
	return -1;
}

static void ev_store(unsigned long page, unsigned long gen)
{
	kt_ev_store(epage, egen, EVN, page, gen);
}
static unsigned long ev_load(unsigned long page)
{
	return kt_ev_load(epage, egen, EVN, page);
}

/* MGLRU hot-page bloom filter: one 64-bit filter per generation bucket. A
 * page that was accessed in a generation gets its bit set; the filters rotate
 * with the histogram, so a hit means "this page was hot in that generation". */
static inline unsigned long bloom_bit(unsigned long page)
{
	return ((page >> 12) * 0x9E3779B1UL) & 63UL;
}
static inline void bloom_add(int mi, unsigned long page)
{
	unsigned long b;
	if (mi < 0) return;
	b = bloom_bit(page);
	(*(mgbloom[mi] + 0)) |= (1UL << b);
	bloom_set++;
}
static inline int bloom_test(int mi, int bucket, unsigned long page)
{
	if (mi < 0) return 0;
	return (int)(((*(mgbloom[mi] + bucket)) >> bloom_bit(page)) & 1UL);
}

/* Folio registry: compound tails share the head page's generation. */
static unsigned long folio_head(unsigned long page)
{
	return kt_folio_head(page, &folio_heads);
}

/* Per-memcg generation row (mem_cgroup pointer identity). */
static int lv_find(void *lv)
{
	unsigned long key=(unsigned long)lv, idx=(key>>4)&(LVN-1), i;
	if(!key) return -1;
	for(i=0;i<LVN;i++){unsigned long j=(idx+i)&(LVN-1);
		if(*(lvkey+j)==key||*(lvkey+j)==0){
			*(lvkey+j)=key;
			return (int)j;
		}}
	return -1;
}

static int mg_find(unsigned long memcg)
{
	unsigned long idx=(memcg>>4)&(MGN-1), i;
	if(!memcg) return -1;
	for(i=0;i<MGN;i++){unsigned long j=(idx+i)&(MGN-1);
		if(*(mgkey+j)==memcg||*(mgkey+j)==0){
			*(mgkey+j)=memcg;
			return (int)j;
		}}
	return -1;
}

static int mg_touch(unsigned long memcg, int ref)
{
	unsigned long idx=(memcg>>4)&(MGN-1), i;
	if(!memcg) return -1;
	for(i=0;i<MGN;i++){unsigned long j=(idx+i)&(MGN-1);
		if(*(mgkey+j)==memcg||*(mgkey+j)==0){
			*(mgkey+j)=memcg;
			if(ref)(*(mgref+j))++;
			return (int)j;
		}}
	return -1;
}

static int lv_for_memcg(unsigned long memcg);

static int a_handler(struct kprobe *p, struct pt_regs *r)
{
	unsigned long page=r->regs[0];
	int mi;
	(void)p;
	if(!page) return 0;
	page=folio_head(page);
	{
		unsigned long memcg=*(unsigned long *)(page+offsetof(struct page, mem_cgroup));
		unsigned long old=ev_load(page), ns;
		int b;
		mi=mg_find(memcg);
	if (mi >= 0) mi = mg_idx(mi);
		if (mi >= 0) mi = mg_idx(mi);
		ns=(mi>=0 && *(mgseq+mi)) ? *(mgseq+mi) : (cur_gen ? cur_gen : 1);
		if(mi>=0 && old){
			unsigned long a=ns>old?ns-old:0;
			b=age_idx(a);
			if(*(mgres[mi]+b)) (*(mgres[mi]+b))--;
		}
		if(mi>=0) (*(mgres[mi]+0))++;
		bloom_add(mi, page);
		ev_store(page, ns);
		if (mi >= 0 && policy_mode == 4) {
			struct kt_lru_gen *g = &sem[mi];
			unsigned long mp, oldtag;
			int ty, gg;
			if (!sem_ok[mi]) {
				kt_lru_gen_init(g, jiffies_p ? *jiffies_p : 0);
				sem_ok[mi] = 1;
				sem_inits++;
			}
			mp = *(volatile unsigned long *)(page + offsetof(struct page, mapping));
			ty = (mp & 1UL) ? KT_ANON : KT_FILE;	/* PAGE_MAPPING_ANON set = anon */
			oldtag = eseq_load(page);
			if (oldtag) {
				int og = kt_gen_from_seq(oldtag);
				if (g->nr_pages[og][ty])
					g->nr_pages[og][ty]--;
			}
			gg = kt_gen_from_seq(g->max_seq);
			g->nr_pages[gg][ty]++;
			eseq_store(page, g->max_seq);
		}
	}
	if(page_to_lruvec_fn && contig_pgdat){
		struct lruvec *plv=page_to_lruvec_fn((struct page *)page, contig_pgdat);
		if(plv){ mi=lv_find(plv); if(mi>=0) (*(lvacc+mi))++; }
	}
	accesses++;
	return 0;
}

static int ev_handler(struct kprobe *p, struct pt_regs *r)
{
	unsigned long page=r->regs[0], memcg, eg, cur;
	int mi, mgi;
	(void)p;
	if(page){ page=folio_head(page);
		eg=ev_load(page);
		memcg=*(unsigned long *)(page+offsetof(struct page, mem_cgroup));
		mg_touch(memcg,0);
		mgi=mg_find(memcg);
		if (mgi >= 0) mgi = mg_idx(mgi);
		cur=(mgi>=0 && *(mgseq+mgi)) ? *(mgseq+mgi) : cur_gen;
		if(mgi>=0){
			unsigned long a = (eg && cur) ? (cur - eg) : 99;
			int b = a==0 ? 0 : a==1 ? 1 : a==2 ? 2 : 3;
			(*(mgev+mgi))++;
			(*(ev_age[mgi]+b))++;
			if(eg && *(mgres[mgi]+b)) (*(mgres[mgi]+b))--;
			if (bloom_test(mgi, b, page)) bloom_hit++;
			else bloom_miss++;
		}
		if (mgi >= 0 && policy_mode == 4) {
			struct kt_lru_gen *g = &sem[mgi];
			unsigned long mp, tag;
			int ty;

			if (!sem_ok[mgi]) {
				kt_lru_gen_init(g, jiffies_p ? *jiffies_p : 0);
				sem_ok[mgi] = 1;
				sem_inits++;
			}
			mp = *(volatile unsigned long *)(page + offsetof(struct page, mapping));
			ty = (mp & 1UL) ? KT_ANON : KT_FILE;	/* PAGE_MAPPING_ANON set = anon */
			tag = eseq_load(page);
			if (tag) {
				int gg = kt_gen_from_seq(tag);
				if (g->nr_pages[gg][ty])
					g->nr_pages[gg][ty]--;
			}
			eseq_store(page, 0);
			/* The 5.10 shadow holds the eviction timestamp that
			 * workingset_eviction() is about to read: this probe runs
			 * before workingset_age_nonresident(), so it is the current
			 * nonresident_age (lruvec+96) plus one base page. */
			if (page_to_lruvec_fn && contig_pgdat) {
				struct lruvec *plv = page_to_lruvec_fn((struct page *)page, contig_pgdat);
				if (plv) {
					unsigned long ev = *(volatile unsigned long *)((char *)plv + 96) + 1;
					etokev_store(ev, g->min_seq[ty]);
				}
			}
		}
		mi=lv_for_memcg(memcg);
		if(mi<0) mi=cur_lv;
		if(mi>=0) mi=lv_idx(mi);
		if(mi>=0){
			if(eg && cur && eg==cur) (*(lvyoung+mi))++;
			else (*(lvcold+mi))++;
		}
	}
	return 0;
}

static void wrap(void *lv, void *sc, void *nr)
{
	int exact;
	int mi = -1;
	unsigned long memcg = 0;

	calls++;
	atomic_inc(&inflight);
	cur_lv = lv_touch(lv);
	exact = (tp_seq != last_tp_seq);
	if (exact) {
		last_tp_seq = tp_seq;
		memcg = (unsigned long)cur_memcg;
		if (cur_lv >= 0 && memcg)
			*(lvmemcg + cur_lv) = memcg;
	}
	tramp_fn(lv, sc, nr);
	if (policy_on) {
		unsigned long *n = nr;
		unsigned long pre = n[0] + n[1] + n[2] + n[3];
		unsigned long kref = (cur_lv >= 0) ? *(volatile unsigned long *)((char *)lv + 112) : 0;
		unsigned long d = force_d ? force_d : ((cur_lv >= 0) ? *(lvdist + cur_lv) : 0);
		int has_d = force_d ? 1 : ((cur_lv >= 0) ? (int)*(lvhas + cur_lv) : 0);
		int gen = 0;

		last_kref = kref;
		if (exact && memcg) {
			mi = mg_find(memcg);
			if (mi >= 0) mi = mg_idx(mi);
			if (mi >= 0) {
				last_seq = *(mgseq + mi);
				last_win = (last_seq > *(mgmin + mi)) ? (last_seq - *(mgmin + mi)) : 1;
				if (last_win < (*(mgwin + mi) ? *(mgwin + mi) : 1))
					last_win = *(mgwin + mi) ? *(mgwin + mi) : 1;
				last_ttl = *(mgttl + mi) ? *(mgttl + mi) : 2;
				last_mgi = mi;
				gen = (int)((last_seq ? last_seq : *(mggen + mi)) & 1);
				if ((++(*(mgscan + mi)) & 63) == 0)
					(*(mggen + mi))++;
				mgattr_exact++;
			}
		} else {
			gen = (cur_lv >= 0) ? (int)(*(lvgen + cur_lv) & 1) : 0;
			mgattr_fb++;
		}
		{
			int branch = 0;
			int can_swap = nr_swap_pages_p ? (*nr_swap_pages_p > 0) : 0;
			unsigned long y = (cur_lv >= 0) ? *(lvyoung + cur_lv) : 0;
			unsigned long c = (cur_lv >= 0) ? *(lvcold + cur_lv) : 0;
			unsigned long ao = 0, aa = 0;
			if (force_young || force_cold) { y = force_young; c = force_cold; }
			if (mi >= 0) {
				ao = *(ev_age[mi]+2) + *(ev_age[mi]+3);
				aa = *(ev_age[mi]+0) + *(ev_age[mi]+1) + ao;
			}
			if (force_aa) { ao = force_ao; aa = force_aa; }
			if (policy_mode == 3 && mi >= 0) {
				/* Stage L/M: tiered generation scanning + hot-page bloom +
				 * MGLRU min_ttl floor. Oldest non-empty generation decides:
				 * hot evictions -> protect the working set (10); cold
				 * evictions -> full scan of the oldest generation (11);
				 * a page evicted inside min_ttl_ms -> defer (12). */
				unsigned long hot_all = bloom_hit + bloom_miss;
				unsigned long hot_pct = hot_all ? (bloom_hit * 100 / hot_all) : 0;
				unsigned long oldest = *(mgres[mi] + 3);
				unsigned long now = jiffies_p ? *jiffies_p : 0;
				unsigned long epj = *(mg_ep_jif + mi);
				/* MGLRU min_ttl: a generation younger than min_ttl_ms is not
				 * evicted yet, so pressure inside that window is deferred. */
				int floor = (now && epj && (now - epj) < ((min_ttl_ms * HZ) / 1000));
				if (floor) {
					n[2] /= 2; n[3] /= 2;
					branch = 12;
					ttl_floor_hits++;
				} else if (oldest && hot_pct >= 60) {
					n[2] /= 2; n[3] /= 2;
					branch = 10;
				} else if (oldest && hot_pct < 40) {
					branch = 11;
				} else {
					kt_policy_nr(n, d, has_d, 32UL * (last_ttl > last_win ? last_ttl : last_win), gen, can_swap, y, c, ao, aa, &branch);
				}
			} else if (policy_mode == 4) {
				/* Stage N (M5 semantic port): the 7.4 lru_gen generation
				 * clock and reclaim/refault decisions:
				 *  - should_run_aging() gates inc_max_seq() (aging only
				 *    when the window is full or eviction is impossible);
				 *  - the oldest evictable generation is reclaimable only
				 *    after timestamps[gen] + min_ttl;
				 *  - a refault is recent when
				 *    abs_diff(max_seq, evict min_seq) < MAX_NR_GENS:
				 *    protect the working set (zero file scan);
				 *  - otherwise the regular decision tree applies. */
				int smi = mi;

				if (smi < 0 && cur_memcg) {
					smi = mg_find((unsigned long)cur_memcg);
					if (smi >= 0) smi = mg_idx(smi);
				}
				if (smi >= 0) {
					unsigned long now = jiffies_p ? *jiffies_p : 0;
					struct kt_lru_gen *g = &sem[smi];
					int sw = can_swap ? 60 : 0;
					int prio = *(s8 *)((char *)sc + 0x2b);
					unsigned long ttl_j = (min_ttl_ms * HZ) / 1000;

					if (!sem_ok[smi]) {
						kt_lru_gen_init(g, now);
						sem_ok[smi] = 1;
						sem_inits++;
					}
					kt_lru_gen_try_inc_min_seq(g, sw);
					if (kt_should_run_aging(g->min_seq[0], g->min_seq[1],
								g->max_seq, sw, prio) &&
					    kt_lru_gen_inc_max_seq(g, g->max_seq, sw, now))
						sem_aged++;
					sem_last_max = g->max_seq;
					sem_last_mina = g->min_seq[0];
					sem_last_minf = g->min_seq[1];
					if (ttl_j && !kt_lruvec_is_reclaimable(g, sw, now, ttl_j)) {
						n[2] /= 2; n[3] /= 2;
						branch = 12;
						sem_ttl_defer++;
						ttl_floor_hits++;
					} else if (sem_last_recent) {
						n[2] = 0; n[3] = 0;
						branch = 1;
						sem_last_recent = 0;	/* one decision per refault */
					} else {
						kt_policy_nr(n, d, has_d, 32UL * (last_ttl > last_win ? last_ttl : last_win),
							     (int)(g->max_seq & 1), can_swap, y, c, ao, aa, &branch);
					}
					if (!can_swap) { n[0] = 0; n[1] = 0; }
				} else {
					kt_policy_nr(n, d, has_d, 32UL * (last_ttl > last_win ? last_ttl : last_win), gen, can_swap, y, c, ao, aa, &branch);
				}
			} else {
				kt_policy_nr(n, d, has_d, 32UL * (last_ttl > last_win ? last_ttl : last_win), gen, can_swap, y, c, ao, aa, &branch);
			}
			if (branch > 0 && branch < 13)
				branch_hist[branch]++;
		}
		pre_total += pre;
		pol_delta += pre - (n[0] + n[1] + n[2] + n[3]);
		policy_applied++;
	}
	{
		unsigned long *n = nr;
		sum_nr += n[0] + n[1] + n[2] + n[3];
		sum_anon += n[0] + n[1];
		sum_file += n[2] + n[3];
		nr_calls++;
		if (nr_calls == 20) { snap_sum = sum_nr; snap_pol = policy_applied;
			sa20 = sum_anon; sf20 = sum_file;
			pre20 = pre_total; d20 = pol_delta;
			y20 = (cur_lv >= 0) ? *(lvyoung + cur_lv) : 0;
			c20 = (cur_lv >= 0) ? *(lvcold + cur_lv) : 0; }
		if (nr_calls == 40) { snap_sum2 = sum_nr; snap_pol2 = policy_applied;
			sa40 = sum_anon; sf40 = sum_file;
			pre40 = pre_total; d40 = pol_delta;
			y40 = (cur_lv >= 0) ? *(lvyoung + cur_lv) : 0;
			c40 = (cur_lv >= 0) ? *(lvcold + cur_lv) : 0; }
	}
	atomic_dec(&inflight);
}

static int lv_for_memcg(unsigned long memcg)
{
	int i;
	if(!memcg) return -1;
	for(i=0;i<LVN;i++) if(*(lvmemcg+i)==memcg && *(lvkey+i)) return i;
	return -1;
}

static int rk_handler(struct kprobe *p, struct pt_regs *r)
{
	unsigned long page=r->regs[0], shadow=r->regs[1], eg, memcg, ev, nonres, d=0;
	int mi;
	(void)p;
	if(page){
		page=folio_head(page);
		memcg=*(unsigned long *)(page+offsetof(struct page, mem_cgroup));
		eg=ev_load(page);
		if(eg){ ev_hits++; last_reuse_dist=cur_gen-eg; }
		mg_touch(memcg,1);
		if (policy_mode == 4) {
			int smi = mg_find(memcg);

			if (smi >= 0) smi = mg_idx(smi);
			if (smi >= 0 && sem_ok[smi]) {
				unsigned long sev = kt_shadow_eviction(shadow), tok;

				if (etokev_load(sev, &tok)) {
					int rec = kt_gen_recent(sem[smi].max_seq, tok);
					sem_last_recent = rec;
					if (rec) sem_recent++;
					else sem_stale++;
				}
			}
		}
		/* Kernel shadow timestamp (mm/workingset.c unpack_shadow):
		 * xa_to_value = shadow >> 1, workingset = >> 2,
		 * NODES_SHIFT=0, MEM_CGROUP_ID_SHIFT=16, bucket_order=0
		 * => eviction = shadow >> 18 (KT_SHADOW_EVICTION_SHIFT). */
		ev = kt_shadow_eviction(shadow);
		mi = -1;
		if(page_to_lruvec_fn && contig_pgdat){
			struct lruvec *plv = page_to_lruvec_fn((struct page *)page, contig_pgdat);
			if(plv){
				mi = lv_find(plv);
				if(mi>=0)
					nonres = *(volatile unsigned long *)((char *)plv + 96);
			}
		} else {
			mi = lv_for_memcg(memcg);
			if(mi>=0)
				nonres = *(volatile unsigned long *)(*(lvkey+mi) + 96);
		}
		if(mi>=0){
			if(nonres >= ev) d = nonres - ev;
			*(lvdist+mi) = d;
			*(lvhas+mi) = 1;
			last_dist = d;
			last_ev = ev; last_nonres = nonres; last_true_dist = d;
			dist_hist[kt_dist_bucket(d)]++;
		}
	}
	refaults++;
	if(cur_lv>=0)(*(lvref+cur_lv))++;
	return 0;
}

static u32 br(u32 insn_addr, unsigned long dest, unsigned long src)
{
	long off=(long)(dest-src);
	(void)insn_addr;
	if(off>=(128L<<20)||off<-(128L<<20)) return 0;
	return 0x14000000u | ((u32)(off>>2)&0x03ffffffu);
}

static void tp_memcg_probe(void *data, void *memcg, bool *skip)
{
	int mi;
	(void)data; (void)skip;
	cur_memcg = memcg;
	tp_seq++;
	mi = mg_find((unsigned long)memcg);
	if (mi >= 0) {
		(*(mgseq + mi))++;
		/* Age the resident histogram: a page resident in generation g is at
		 * age seq-g, so every seq increment shifts bucket i -> i+1 and bucket 3
		 * saturates. Without this shift accesses only ever land in bucket 0 and
		 * min_seq collapses to seq (the pre-fix degenerate behaviour). */
		(*(mgres[mi]+3)) += (*(mgres[mi]+2));
		(*(mgres[mi]+2)) = (*(mgres[mi]+1));
		(*(mgres[mi]+1)) = (*(mgres[mi]+0));
		(*(mgres[mi]+0)) = 0;
		(*(mgbloom[mi]+3)) |= (*(mgbloom[mi]+2));
		(*(mgbloom[mi]+2)) = (*(mgbloom[mi]+1));
		(*(mgbloom[mi]+1)) = (*(mgbloom[mi]+0));
		(*(mgbloom[mi]+0)) = 0;
		bloom_rot++;
		if (jiffies_p) *(mg_ep_jif + mi) = *jiffies_p;
		(*(mgwin + mi)) = (*(mgseq + mi)) > 2 ? 2 : (*(mgseq + mi));
		*(mgttl + mi) = kt_ttl_step(*(mgev + mi), *(mgref + mi),
					    *(mgttl + mi));
		{
			unsigned long sq = *(mgseq + mi), mn = sq;
			if (*(mgres[mi]+3)) mn = sq > 3 ? sq - 3 : 0;
			else if (*(mgres[mi]+2)) mn = sq > 2 ? sq - 2 : 0;
			else if (*(mgres[mi]+1)) mn = sq > 1 ? sq - 1 : 0;
			*(mgmin + mi) = mn;
		}
	}
}

static void tp_attach(void)
{
	if (tp_attached || !tp_ptr || !tp_reg) return;
	if (tp_reg((struct tracepoint *)tp_ptr, (void *)tp_memcg_probe, (void *)0) == 0) {
		tp_attached = 1;
		pr_info("ktramp: memcg tracepoint attached\n");
	} else {
		pr_warn("ktramp: memcg tracepoint attach failed\n");
	}
}

static void tp_detach(void)
{
	if (!tp_attached || !tp_ptr || !tp_unreg) return;
	tp_unreg((struct tracepoint *)tp_ptr, (void *)tp_memcg_probe, (void *)0);
	tp_attached = 0;
	cur_memcg = (void *)0;
}

static int patch_on(void)
{
	u32 *tp;
	int i;
	if(patched) return 0;
	if (num_online_cpus() > 1 && !allow_smp) return -EPERM;
	if(!target||!do_patch||!mpatch) return -ENOENT;   /* stop_machine API required: nosync can tear a live entry */
	orig0=*(volatile u32*)target;
	tramp=(void*)((alloc_fn)0);
	/* allocate trampoline */
	{
		alloc_fn a=(alloc_fn)0; setx_fn sx=(setx_fn)0; flush_fn fl=(flush_fn)0;
		/* resolved addresses stored in globals below */
		extern unsigned long kln_sym(const char*);
		a=(alloc_fn)kln_sym("module_alloc");
		sx=(setx_fn)kln_sym("set_memory_x");
		fl=(flush_fn)kln_sym("__flush_icache_range");
		if(!a||!sx||!fl) return -ENOENT;
		tramp=(void*)a(PAGE_SIZE);
		if(!tramp) return -ENOMEM;
		tp=(u32*)tramp;
		for(i=0;i<7;i++) tp[i]=*(volatile u32*)(target+i*4);
		tp[7]=br(0,(unsigned long)(target+28),(unsigned long)(tramp)+28);
		if(!tp[7]) return -ERANGE;
		fl((unsigned long)tramp,(unsigned long)tramp+32);
		sx((unsigned long)tramp,1);
		fl((unsigned long)tramp,(unsigned long)tramp+32);
	}
	tramp_fn=(void(*)(void*,void*,void*))tramp;
	{
		u32 b=br(0,(unsigned long)wrap,(unsigned long)target);
		if(!b) return -ERANGE;
		{
			void *a[1]; u32 ins[1];
			a[0]=(void*)target; ins[0]=b;
			if (mpatch(a,ins,1)) return -EIO;
		}
	}
	patched=1;
	return 0;
}

static int patch_off(void)
{
	if(!patched) return 0;
	if (mpatch) { void *a[1]; u32 ins[1]; a[0]=(void*)target; ins[0]=orig0; if(mpatch(a,ins,1)) return -EIO; }
	else if(do_patch((void*)target,orig0)) return -EIO;
	patched=0;
	return 0;
}

static ssize_t k_read(struct file*f,char __user*buf,size_t len,loff_t*off)
{
	(void)f; mutex_lock(&kbuf_lock); kp=kbuf;
	put("ktramp target=");puthex(target);put(" tramp=");puthex((unsigned long)tramp);
	put(" patched=");putdec(patched);put(" policy=");putdec(policy_on);put(" calls=");putdec(calls);
	put(" refaults=");putdec(refaults);put(" dist=");putdec(last_dist);put(" sum_nr=");putdec((long)sum_nr);put(" nr_calls=");putdec((long)nr_calls);put(" policy_applied=");putdec((long)policy_applied);put(" sum20=");putdec((long)snap_sum);put(" pol20=");putdec((long)snap_pol);put(" kref=");putdec((long)last_kref);put(" sum40=");putdec((long)snap_sum2);put(" pol40=");putdec((long)snap_pol2);
	{
		int n=0,i; for(i=0;i<LVN;i++) if(*(lvkey+i)) n++;
		put(" lv=");putdec(n);
		n=0; for(i=0;i<MGN;i++) if(*(mgkey+i)) n++;
		put(" mg=");putdec(n);
		put(" mgattr=");putdec((long)mgattr_exact);put("/");putdec((long)mgattr_fb);
		put(" seq=");putdec((long)last_seq);put(" win=");putdec((long)last_win);put(" min=");putdec((long)(last_mgi>=0?*(mgmin+mg_idx(last_mgi)):0));put(" ttl=");putdec((long)last_ttl);
		{int ri;put(" res=");for(ri=0;ri<4;ri++){if(ri)put(",");putdec((long)(last_mgi>=0?*(mgres[mg_idx(last_mgi)]+ri):0));}}
		put(" oldest=");putdec((long)(last_mgi>=0?*(mgres[mg_idx(last_mgi)]+3):0));
		put(" bloom=");putdec((long)bloom_set);put(",");putdec((long)bloom_hit);put(",");putdec((long)bloom_miss);put(",");putdec((long)bloom_rot);
		put(" ttlfloor=");putdec((long)ttl_floor_hits);put(" minttl=");putdec((long)min_ttl_ms);put(" oob=");putdec((long)oob_mg);put(",");putdec((long)oob_lv);
		put(" sem=");putdec((long)sem_inits);put(",");putdec((long)sem_aged);put(",");putdec((long)sem_recent);put(",");putdec((long)sem_stale);put(",");putdec((long)sem_ttl_defer);
		put(" seqmax=");putdec((long)sem_last_max);put(" seqmin=");putdec((long)sem_last_mina);put("/");putdec((long)sem_last_minf);
		{int ai;put(" age=");for(ai=0;ai<4;ai++){if(ai)put(",");putdec((long)(last_mgi>=0?*(ev_age[last_mgi]+ai):0));}}
		put(" folio=");putdec((long)folio_heads);
		put(" dist_hist=");putdec((long)dist_hist[0]);put(",");putdec((long)dist_hist[1]);put(",");putdec((long)dist_hist[2]);put(",");putdec((long)dist_hist[3]);
		put(" branch=");putdec((long)branch_hist[1]);put(",");putdec((long)branch_hist[2]);put(",");putdec((long)branch_hist[3]);put(",");putdec((long)branch_hist[4]);put(",");putdec((long)branch_hist[5]);put(",");putdec((long)branch_hist[6]);put(",");putdec((long)branch_hist[7]);put(",");putdec((long)branch_hist[8]);put(",");putdec((long)branch_hist[9]);put(",");putdec((long)branch_hist[10]);put(",");putdec((long)branch_hist[11]);put(",");putdec((long)branch_hist[12]);
		put(" acc=");putdec((long)accesses);put(" yc=");putdec((long)y20);put("/");putdec((long)c20);put(" yc40=");putdec((long)y40);put("/");putdec((long)c40);
		put(" af20=");putdec((long)sa20);put("/");putdec((long)sf20);put(" af40=");putdec((long)sa40);put("/");putdec((long)sf40);put(" swap=");putdec(nr_swap_pages_p?(*nr_swap_pages_p):-1);
		put(" pre20=");putdec((long)pre20);put(" delta20=");putdec((long)d20);put(" pre40=");putdec((long)pre40);put(" delta40=");putdec((long)d40);
		put(" fd=");putdec((long)force_d);put(" fyc=");putdec((long)force_young);put("/");putdec((long)force_cold);put(" fa=");putdec((long)force_ao);put("/");putdec((long)force_aa);put(" ev=");putdec((long)last_ev);put(" nonres=");putdec((long)last_nonres);put(" tdist=");putdec((long)last_true_dist);put(" evhits=");putdec((long)ev_hits);put(" reuse=");putdec((long)last_reuse_dist);
	}
	put("\n");
	put("off: page.flags=");putdec((long)offsetof(struct page, flags));
	put(" page.mem_cgroup=");putdec((long)offsetof(struct page, mem_cgroup));
	put(" lruvec.size=");putdec((long)sizeof(struct lruvec));
	put(" lruvec.flags=");putdec((long)offsetof(struct lruvec, flags));
	put(" lruvec.pgdat=");putdec((long)offsetof(struct lruvec, pgdat));put("\n");
	if(!k_srb){ mutex_unlock(&kbuf_lock); return -EIO; }
	{ long ret = k_srb(buf,len,off,kbuf,(size_t)(kp-kbuf)); mutex_unlock(&kbuf_lock); return ret; }
}

static ssize_t k_write(struct file*f,const char __user*ubuf,size_t len,loff_t*ppos)
{
	char tmp[8];long n;int rc;(void)f;
	if(!k_swb)return -EIO;
	n=k_swb(tmp,sizeof(tmp)-1,ppos,ubuf,len);if(n<0)return n;if((size_t)n<(size_t)len)return -EINVAL;tmp[n]=0;
	/* Fail closed: enabling a policy patches kernel text. Only an explicit
	 * insmod ktramp.allow_patch=1 may do that; 0/1 (restore/detach) always work. */
	if(tmp[0]!='0' && tmp[0]!='1' && !allow_patch) return -EPERM;
	if (tmp[0] == 'a') { char *q=tmp+1; force_ao=0; while(*q>='0'&&*q<='9') force_ao=force_ao*10+(unsigned long)(*q++-'0'); if(force_ao>100) force_ao=100; force_aa=100; force_young=40; force_cold=60; policy_mode=2; policy_on=1; rc=patch_on(); if(!rc) tp_attach(); }
	else if (tmp[0] == 'y') { char *q=tmp+1; force_young=0; while(*q>='0'&&*q<='9') force_young=force_young*10+(unsigned long)(*q++-'0'); if(force_young>100) force_young=100; force_cold=100-force_young; policy_mode=2; policy_on=1; rc=patch_on(); if(!rc) tp_attach(); }
	else if (tmp[0] == 't') { char *q=tmp+1; force_d=0; while(*q>='0'&&*q<='9') force_d=force_d*10+(unsigned long)(*q++-'0'); policy_mode=2; policy_on=1; rc=patch_on(); if(!rc) tp_attach(); }
	else if (tmp[0] == 'm') { char *q=tmp+1; min_ttl_ms=0; while(*q>='0'&&*q<='9') min_ttl_ms=min_ttl_ms*10+(unsigned long)(*q++-'0'); if(min_ttl_ms>60000) min_ttl_ms=60000; policy_mode=3; policy_on=1; rc=patch_on(); if(!rc) tp_attach(); }
	else if (tmp[0] == '4') { sem_reset(); policy_mode = 4; policy_on = 1; rc = patch_on(); if (!rc) tp_attach(); }
	else if (tmp[0] == '3') { policy_mode = 3; policy_on = 1; rc = patch_on(); if (!rc) tp_attach(); }
	else if (tmp[0] == '2') { policy_mode = 2; policy_on = 1; rc = patch_on(); if (!rc) tp_attach(); }
	else if (tmp[0] == '1') { tp_detach(); policy_on = 0; policy_mode = 0; rc = patch_on(); }
	else { tp_detach(); policy_on = 0; policy_mode = 0; rc = patch_off(); }
	return rc?rc:(ssize_t)len;
}

static const struct proc_ops k_pops={.proc_read=k_read,.proc_write=k_write};

/* global resolver filled in init */
static kallsyms_fn g_kln;
unsigned long kln_sym(const char*name){return g_kln?g_kln(name):0;}

static unsigned long sym(const char*name){struct kprobe k={.symbol_name=name};unsigned long a=0;if(register_kprobe(&k)==0){a=(unsigned long)k.addr;unregister_kprobe(&k);}return a;}

static int __init kt_init(void)
{
	g_kln=(kallsyms_fn)sym("kallsyms_lookup_name");
	jiffies_p=(unsigned long *)g_kln("jiffies");
	if(!jiffies_p) jiffies_p=(unsigned long *)sym("jiffies");
	if(!g_kln){pr_err("ktramp: no kln\n");return -ENOENT;}
	target=g_kln("get_scan_count");
	do_patch=(patch_fn)g_kln("aarch64_insn_patch_text_nosync");
	mpatch=(mpatch_fn)g_kln("aarch64_insn_patch_text");
	{
		pc_fn pc=(pc_fn)g_kln("proc_create");
		k_remove=(pr_fn)g_kln("proc_remove");
		k_srb=(srb_fn)g_kln("simple_read_from_buffer");
		k_swb=(swb_fn)g_kln("simple_write_to_buffer");
		if(pc&&k_srb)kpde=pc("ktramp",0644,NULL,&k_pops);
	}
	nr_swap_pages_p=(long*)g_kln("nr_swap_pages");
	page_to_lruvec_fn=(ptl_fn)g_kln("page_to_lruvec");
	contig_pgdat=(void*)g_kln("contig_page_data");
	pr_info("ktramp: ptl=%px pgdat=%px\n",(void*)page_to_lruvec_fn,contig_pgdat);
	tp_ptr=(void*)g_kln("__tracepoint_android_vh_shrink_node_memcgs");
	tp_reg=(tpreg_fn)g_kln("tracepoint_probe_register");
	tp_unreg=(tpunreg_fn)g_kln("tracepoint_probe_unregister");
	pr_info("ktramp: tp=%px reg=%px unreg=%px\n",tp_ptr,(void*)tp_reg,(void*)tp_unreg);
	akp.pre_handler=a_handler;
	if(register_kprobe(&akp)==0) ak_reg=1;
	else pr_err("ktramp: access kprobe failed\n");
	ekp.pre_handler=ev_handler;
	if(register_kprobe(&ekp)==0) ek_reg=1; else pr_err("ktramp: eviction kprobe failed\n");
	rkp.pre_handler=rk_handler;
	if(register_kprobe(&rkp)==0) rk_reg=1; else pr_err("ktramp: refault kprobe failed\n");
	pr_err("ktramp: target=%px patch=%px proc=%d\n",(void*)target,do_patch,kpde!=NULL);
	return 0;
}

static void __exit kt_exit(void)
{
	tp_detach();
	patch_off();
	/* After the entry is restored no new caller can enter wrap; wait for the
	 * in-flight ones before the module text is unmapped. */
	{
		int w = 0;
		while (atomic_read(&inflight) && w < 200) { msleep(10); w++; }
		if (atomic_read(&inflight)) pr_err("ktramp: inflight=%d at unload\n", atomic_read(&inflight));
	}
	if(ak_reg)unregister_kprobe(&akp);
	if(ek_reg)unregister_kprobe(&ekp);
	if(rk_reg)unregister_kprobe(&rkp);
	if(kpde&&k_remove)k_remove(kpde);
	pr_err("ktramp: exit\n");
}
module_init(kt_init);module_exit(kt_exit);
MODULE_LICENSE("GPL");MODULE_DESCRIPTION("get_scan_count trampoline probe");MODULE_AUTHOR("h2");
