/* alloc_tag_guest.c — freestanding aarch64 guest for the alloc_tag 1.1.0
 * gate. Deterministic allocation pressure:
 *   phase A: mmap 8 MiB anon + touch every page + read /proc/alloc_tag
 *   phase B: munmap the region + read /proc/alloc_tag again
 * The host gate asserts live_bytes rose by ~8 MiB then fell back.
 *
 * Built like faultout (raw syscalls, no libc):
 *   clang -O2 -static -nostdlib -fno-stack-protector -ffreestanding \
 *         -Wl,-e,_start -o alloc_tag_guest tests/alloc_tag_guest.c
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

void start_c(u64 *sp);

__attribute__((naked, noreturn)) void _start(void) {
	asm volatile("mov x0, sp\n\tb start_c\n");
}

#define PAGE 4096UL
#define PROT_READ 1
#define PROT_WRITE 2
#define MAP_PRIVATE 0x02
#define MAP_ANON 0x20

#define SYS_close 57
#define SYS_read 63
#define SYS_openat 56
#define SYS_mmap 222
#define SYS_munmap 215
#define SYS_exit_group 94

static void show(const char *tag) {
	char buf[3072];
	long fd = sc(SYS_openat, -100, (long)"/proc/alloc_tag", 0, 0, 0, 0);
	long n;
	if (fd < 0) { puts_("SHOWFAIL\n"); return; }
	n = sc(SYS_read, fd, (long)buf, sizeof(buf) - 1, 0, 0, 0);
	sc(SYS_close, fd, 0, 0, 0, 0, 0);
	puts_("PH ");
	puts_(tag);
	puts_(" len=");
	if (n > 0) {
		buf[n] = 0;
		sc(64, 1, (long)buf, n, 0, 0, 0);
	}
	puts_("\nPHEND ");
	puts_(tag);
	puts_("\n");
}

void start_c(u64 *sp) {
	(void)sp;
	volatile unsigned char *p;
	long base, i, r;
	const long npages = 2048;	/* 8 MiB */

	show("before");
	base = sc(SYS_mmap, 0, npages * PAGE, PROT_READ | PROT_WRITE,
		 MAP_PRIVATE | MAP_ANON, -1, 0);
	p = (volatile unsigned char *)base;
	for (i = 0; i < npages; i++)
		p[i * PAGE] = (unsigned char)i;
	puts_("TOUCHED\n");
	show("held");
	r = sc(SYS_munmap, base, npages * PAGE, 0, 0, 0, 0);
	puts_("MUNMAP_RC ");
	puts_(r == 0 ? "0\n" : "FAIL\n");
	show("after");
	puts_("GUEST_DONE\n");
	sc(SYS_exit_group, 0, 0, 0, 0, 0, 0);
	__builtin_unreachable();
}
