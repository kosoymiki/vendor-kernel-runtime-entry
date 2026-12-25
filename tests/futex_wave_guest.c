/* futex_wave_guest.c — freestanding aarch64 guest for futex2 handlers.
 *   futex_wait(455)    on mismatch -> -EAGAIN (no sleep)
 *   futex_wake(454)    wake 1      -> 0 woken
 *   futex_waitv(449)   one entry mismatch + zero timeout -> -EAGAIN/-ETIMEDOUT
 *   futex_requeue(456) no waiters  -> 0
 * FUTEX2 flags: SIZE_U32=2 PRIVATE=0x80 -> 0x82.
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

static volatile unsigned int f1 = 0;
static volatile unsigned int f2 = 0;
struct wv { unsigned long long val, uaddr; unsigned int flags; unsigned int reserved; };

void start_c(u64 *sp) {
	(void)sp;
	long r;
	struct wv w[2];

	/* futex_wait mismatch: expect value 1, word is 0 -> -EAGAIN */
	r = sc(455, (long)&f1, 1, ~0UL, 0x82, 0, 0);
	puts_("futex_wait_mismatch=");
	putdec_(r); puts_("\n");

	/* futex_wake with mask all: no waiters -> 0 */
	r = sc(454, (long)&f1, ~0UL, 1, 0x82, 0, 0);
	puts_("futex_wake=");
	putdec_(r); puts_("\n");

	/* futex_waitv: one entry, mismatch, no timeout ptr -> -EAGAIN */
	w[0].val = 1; w[0].uaddr = (unsigned long)&f1; w[0].flags = 0x82; w[0].reserved = 0;
	r = sc(449, (long)w, 1, 0, 0, 0, 0);
	puts_("futex_waitv_mismatch=");
	putdec_(r); puts_("\n");

	/* futex_requeue: no waiters on either -> 0 */
	w[0].val = 0; w[0].uaddr = (unsigned long)&f1; w[0].flags = 0x82; w[0].reserved = 0;
	w[1].val = 0; w[1].uaddr = (unsigned long)&f2; w[1].flags = 0x82; w[1].reserved = 0;
	r = sc(456, (long)w, 0, 0, 0, 0, 0);
	puts_("futex_requeue=");
	putdec_(r); puts_("\n");

	puts_("GUEST_DONE\n");
	sc(94, 0, 0, 0, 0, 0, 0);
	__builtin_unreachable();
}
