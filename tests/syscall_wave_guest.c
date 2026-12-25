/* syscall_wave_guest.c — freestanding aarch64 guest for the syscall_track
 * 1.1.0 dispatch gate. Calls the new 7.4 numbers directly:
 *   451 cachestat(fd, range, out, 0)      on a tmpfile with written pages
 *   462 mseal(addr, len, 0)               on a live anon mapping
 *   441 epoll_pwait2(epfd, ev, 1, ts, 0, 0)  with zero timeout
 *   460 lsm_list_modules (fallback check: must be -ENOSYS from vendor)
 * Prints signed returns; host gate asserts markers.
 *
 * Built like faultout (raw syscalls, no libc).
 */
typedef unsigned long u64;

static inline long sc(long n, long a, long b, long c, long d, long e, long f) {
	register long x8 asm("x8") = n;
	register long x0 asm("x0") = a;
	register long x1 asm("x1") = b;
	register long x2 asm("x2") = c;
	register long x3 asm("x3") = d;
	register long x4 asm("x4") = e;
	register long x5 asm("x5") = f;
	asm volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
	return x0;
}

static void puts_(const char *s) {
	long n = 0;
	while (s[n]) n++;
	sc(64, 1, (long)s, n, 0, 0, 0);
}

static void putdec_(long v) {
	char b[24];
	int i = 0;
	if (v < 0) { puts_("-"); v = -v; }
	if (!v) b[i++] = '0';
	while (v > 0 && i < 23) { b[i++] = '0' + (v % 10); v /= 10; }
	while (i > 0) sc(64, 1, (long)&b[--i], 1, 0, 0, 0);
}

void start_c(u64 *sp);

__attribute__((naked, noreturn)) void _start(void) {
	asm volatile("mov x0, sp\n\tb start_c\n");
}

#define PAGE 4096UL
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 0x02
#define MAP_ANON 0x20
#define EPOLL_CLOEXEC 02000000

struct csr { unsigned long long off, len; };
struct csout { unsigned long long nr_cache, nr_dirty, nr_writeback, nr_evicted, nr_recently; };
struct ev { unsigned int events; unsigned long long data; };
struct ts2 { long sec; long nsec; };

void start_c(u64 *sp) {
	(void)sp;
	long fd, m, cs_nr, mseal_rc, ep_rc, fb_rc;
	static struct csr range;
	static struct csout out;
	static struct ev evs[4];
	static struct ts2 ts;
	char wbuf[PAGE];

	fd = sc(56, -100, (long)"/tmp/swfile", 0x241, 0644, 0, 0);
	if (fd < 0) { puts_("OPENFAIL\n"); sc(94, 1, 0, 0, 0, 0, 0); }
	{
		int i;
		for (i = 0; i < (int)PAGE; i++) wbuf[i] = 'A';
		sc(64, fd, (long)wbuf, PAGE, 0, 0, 0);
		sc(64, fd, (long)wbuf, PAGE, 0, 0, 0);
	}
	sc(84, fd, 0, 2 * PAGE, 3 /*SYNC_FILE_RANGE_WRITE*/, 0, 0);

	range.off = 0;
	range.len = 2 * PAGE;
	cs_nr = sc(451, fd, (long)&range, (long)&out, 0, 0, 0);
	puts_("cachestat_rc=");
	putdec_(cs_nr);
	puts_(" nr_cache=");
	putdec_((long)out.nr_cache);
	puts_(" nr_dirty=");
	putdec_((long)out.nr_dirty);
	puts_("\n");

	m = sc(222, 0, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	mseal_rc = sc(462, m, 2 * PAGE, 0, 0, 0, 0);
	puts_("mseal_rc=");
	putdec_(mseal_rc);
	puts_("\n");

	{
		long ep = sc(20, EPOLL_CLOEXEC, 0, 0, 0, 0, 0);
		ts.sec = 0; ts.nsec = 0;
		ep_rc = sc(441, ep, (long)evs, 4, (long)&ts, 0, 0);
		puts_("epoll_pwait2_rc=");
		putdec_(ep_rc);
		puts_("\n");
		if (ep >= 0) sc(57, ep, 0, 0, 0, 0, 0);
	}

	fb_rc = sc(460, 0, 0, 0, 0, 0, 0);
	puts_("fallback460_rc=");
	putdec_(fb_rc);
	puts_("\n");

	puts_("GUEST_DONE\n");
	sc(94, 0, 0, 0, 0, 0, 0);
	__builtin_unreachable();
}
