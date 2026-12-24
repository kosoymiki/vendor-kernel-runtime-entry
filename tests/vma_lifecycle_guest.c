/* vma_lifecycle_guest.c — freestanding aarch64 guest for the vma_wrap
 * 1.1.0 lifecycle-registry gate. Exercises deterministic VMA operations
 * and prints phase markers; the host gate asserts on /proc/vma_wrap.
 *
 * Build like faultout (raw syscalls, no libc):
 *   clang -O2 -static -nostdlib -fno-stack-protector -ffreestanding \
 *         -Wl,-e,_start -o vma_lifecycle_guest tests/vma_lifecycle_guest.c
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

static void puthex_(long v) {
	char b[20];
	int i = 0;
	if (v < 0) { puts_("-"); putdec_(-v); return; }
	if (!v) { puts_("0x0 "); return; }
	while (v > 0 && i < 18) { b[i++] = "0123456789abcdef"[v & 15]; v >>= 4; }
	sc(64, 1, (long)"0x", 2, 0, 0, 0);
	while (i > 0) sc(64, 1, (long)&b[--i], 1, 0, 0, 0);
}

#define PAGE 4096UL
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 0x02
#define MAP_FIXED_NOREPLACE 0x100000
#define MAP_FIXED_GUEST 0x10
#define MREMAP_FIXED 2

#define SYS_close 57
#define SYS_read 63
#define SYS_openat 56
#define SYS_ftruncate 46
#define SYS_mmap 222
#define SYS_munmap 215
#define SYS_mprotect 226
#define SYS_mremap 216
#define SYS_brk 117
#define SYS_fork 220
#define SYS_exit 93
#define SYS_wait4 260
#define SYS_exit_group 94
#define AT_FDCWD_FDCWD (-1L)

void start_c(u64 *sp);

__attribute__((naked, noreturn)) void _start(void) {
	asm volatile("mov x0, sp\n\tb start_c\n");
}

static void show(const char *tag) {
	char buf[2048];
	long fd = sc(SYS_openat, (long)-100L, (long)"/proc/vma_wrap", 0, 0, 0, 0);
	long n;
	if (fd < 0) { puts_("SHOWFAIL\n"); return; }
	n = sc(SYS_read, fd, (long)buf, sizeof(buf) - 1, 0, 0, 0);
	sc(SYS_close, fd, 0, 0, 0, 0, 0);
	puts_("PH ");
	puts_(tag);
	puts_(" len=");
	puthex_(n);
	puts_("\n");
	if (n > 0) {
		buf[n] = 0;
		sc(64, 1, (long)buf, n, 0, 0, 0);
	}
	puts_("\n");
}

void start_c(u64 *sp) {
	(void)sp;
	long fd, a, b, anon, r;
	char *addr2;
	int status = 0;

	fd = sc(SYS_openat, (long)-100L, (long)"/tmp/lcfile", 0x42 /*O_CREAT|O_RDWR*/, 0644, 0, 0);
	if (fd < 0) { puts_("OPENFAIL\n"); sc(SYS_exit_group, 1, 0, 0, 0, 0, 0); }
	sc(SYS_ftruncate, fd, 65536, 0, 0, 0, 0);

	/* phase 1: adjacent same-file mmaps (merge candidate) */
	/* sc() arg order == syscall order: (addr,len,prot,flags,fd,offset) */
	a = sc(SYS_mmap, 0, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	puts_("mmap0=");
	puthex_(a);
	puts_("\n");
	addr2 = (char *)a + PAGE;
	b = sc(SYS_mmap, (long)addr2, PAGE, PROT_READ | PROT_WRITE,
	       MAP_PRIVATE | MAP_FIXED_GUEST, fd, PAGE);
	puts_("mmap1=");
	putdec_(b);
	puts_("\n");
	show("merge");

	/* phase 2: anon region, interior munmap hole (split) */
	anon = sc(SYS_mmap, 0, 4 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | 0x20 /*ANON*/, -1, 0);
	puts_("anon=");
	puthex_(anon);
	puts_("\n");
	r = sc(SYS_munmap, anon + PAGE, PAGE, 0, 0, 0, 0);
	puts_("munmap_hole=");
	puthex_(r);
	puts_("\n");
	show("split");

	/* phase 3: partial mprotect (split head + modify) */
	r = sc(SYS_mprotect, anon + 2 * PAGE, PAGE, PROT_READ, 0, 0, 0);
	puts_("mprotect=");
	puthex_(r);
	puts_("\n");
	show("modify");

	/* phase 4: mremap grow a fresh contiguous anon region */
	{
		long c2 = sc(SYS_mmap, 0, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | 0x20 /*ANON*/, -1, 0);
		puts_("anon2=");
		puthex_(c2);
		puts_("\n");
		r = sc(SYS_mremap, c2, 2 * PAGE, 3 * PAGE, 1, 0, 0);
	}
	puts_("mremap=");
	putdec_(r);
	puts_("\n");
	show("mremap");

	/* phase 5: brk grow by 2 pages */
	{
		long cur = sc(SYS_brk, 0, 0, 0, 0, 0, 0);
		long nb = sc(SYS_brk, cur + 2 * PAGE, 0, 0, 0, 0, 0);

		puts_("brk=");
		puthex_(nb);
		puts_("\n");
	}
	show("brk");

	/* phase 6: child maps a page and exits (exit_mmap drop) */
	{
		long pid = sc(SYS_fork, 0, 0, 0, 0, 0, 0);

		if (pid == 0) {
			long m = sc(SYS_mmap, 0, PAGE, PROT_READ | PROT_WRITE,
				    MAP_PRIVATE | 0x20, 0, 0);
			(void)m;
			sc(SYS_exit, 0, 0, 0, 0, 0, 0);
		}
		sc(SYS_wait4, pid, (long)&status, 0, 0, 0, 0);
	}
	show("drop");

	puts_("GUEST_DONE\n");
	sc(SYS_exit_group, 0, 0, 0, 0, 0, 0);
	__builtin_unreachable();
}
