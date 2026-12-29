/* ntsync_guest.c — freestanding aarch64 guest for the ntsync module gate.
 *   open /dev/ntsync, create sem(count=1,max=1), wait_any timeout 0 on the
 *   sem with count 1 -> success acquire (count becomes 0); release ->
 *   count back to 1; create event, set, wait_any -> success; reset,
 *   wait_any with 10ms timeout -> -ETIMEDOUT expected.
 * Prints signed results; host gate asserts markers.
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
static void puts_(const char *s) { long n=0; while(s[n]) n++; sc(64,1,(long)s,n,0,0,0); }
static void putdec_(long v) {
	char b[24]; int i=0;
	if (v<0){ puts_("-"); v=-v; }
	if (!v) b[i++]='0';
	while (v>0 && i<23){ b[i++]='0'+(v%10); v/=10; }
	while (i>0) sc(64,1,(long)&b[--i],1,0,0,0);
}
void start_c(u64 *sp);
__attribute__((naked, noreturn)) void _start(void){ asm volatile("mov x0, sp\n\tb start_c\n"); }

/* ioctl numbers (uapi/linux/ntsync.h): _IOW/_IOWR/_IOR 'N' */
#define IOC(dir,type,nr,size) (((dir)<<30)|((type)<<8)|(nr)|((size)<<16))
struct sem_args { unsigned int count, max; };
struct mut_args { unsigned int owner, count; };
struct ev_args { unsigned int manual, signaled; };
struct wait_args {
	unsigned long long timeout, objs;
	unsigned int count, index, flags, owner, alert, pad;
};

void start_c(u64 *sp) {
	(void)sp;
	long dev, semfd, evfd, r;
	struct sem_args sa;
	struct ev_args ea;
	struct wait_args wa;
	unsigned int idx;

	dev = sc(56, -100, (long)"/dev/ntsync", 2 /*O_RDWR*/, 0, 0, 0);
	puts_("dev=");
	putdec_(dev); puts_("\n");
	if (dev < 0) { puts_("GUEST_DONE\n"); sc(94, 1, 0, 0, 0, 0, 0); }

	sa.count = 1; sa.max = 1;
	r = sc(29, dev, IOC(1,'N',0x80,sizeof(sa)), (long)&sa, 0, 0, 0);
	semfd = r;
	puts_("create_sem_fd=");
	putdec_(semfd); puts_("\n");

	/* wait_any: objs array with one fd */
	{
		unsigned long long arr[1];
		arr[0] = (unsigned long long)semfd;
		wa.timeout = 0; wa.objs = (unsigned long long)arr;
		wa.count = 1; wa.index = 0; wa.flags = 0; wa.owner = 0; wa.alert = 0; wa.pad = 0;
		r = sc(29, dev, IOC(3,'N',0x82,sizeof(wa)), (long)&wa, 0, 0, 0);
		puts_("wait_any_acquire=");
		putdec_(r); puts_("\n");
		idx = wa.index;
		puts_("wait_any_index=");
		putdec_(idx); puts_("\n");
	}

	/* release back */
	{
		unsigned int prev = 0;
		r = sc(29, semfd, IOC(3,'N',0x81,4), (long)&prev, 0, 0, 0);
		puts_("sem_release=");
		putdec_(r); puts_("\n");
	}

	/* event: create (manual=1, signaled=0), set, wait_any ok, reset, timeout */
	ea.manual = 1; ea.signaled = 0;
	r = sc(29, dev, IOC(1,'N',0x87,sizeof(ea)), (long)&ea, 0, 0, 0);
	evfd = r;
	puts_("create_event_fd=");
	putdec_(evfd); puts_("\n");
	{
		unsigned int dummy = 0;
		r = sc(29, evfd, IOC(2,'N',0x88,4), (long)&dummy, 0, 0, 0);
		puts_("event_set=");
		putdec_(r); puts_("\n");
	}
	{
		unsigned long long arr[1];
		arr[0] = (unsigned long long)evfd;
		wa.timeout = 10000000ULL; /* 10ms in ns */
		wa.objs = (unsigned long long)arr;
		wa.count = 1; wa.index = 0; wa.flags = 0;
		r = sc(29, dev, IOC(3,'N',0x82,sizeof(wa)), (long)&wa, 0, 0, 0);
		puts_("event_wait=");
		putdec_(r); puts_("\n");
	}
	{
		unsigned int dummy = 0;
		sc(29, evfd, IOC(2,'N',0x89,4), (long)&dummy, 0, 0, 0);
	}
	{
		unsigned long long arr[1];
		arr[0] = (unsigned long long)evfd;
		wa.timeout = 10000000ULL;
		wa.objs = (unsigned long long)arr;
		wa.count = 1; wa.index = 0; wa.flags = 0;
		r = sc(29, dev, IOC(3,'N',0x82,sizeof(wa)), (long)&wa, 0, 0, 0);
		puts_("event_timeout=");
		putdec_(r); puts_("\n");
	}

	puts_("GUEST_DONE\n");
	sc(94, 0, 0, 0, 0, 0, 0);
	__builtin_unreachable();
}
