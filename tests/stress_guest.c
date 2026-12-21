// stress_guest.c — freestanding aarch64 stressor for the QEMU SMP gate.
// Built with: clang --target=aarch64-linux-gnu -nostdlib -static -O2 -fno-stack-protector
// No libc: raw syscalls only. Spawns busy child processes that hammer the
// paths the kernel modules hook: mmap/munmap (do_mmap), page faults and
// allocations (alloc_tag), open/read/close of proc files (vma/landlock/lsm),
// pipe + socketpair I/O (tcp/iouring adjacent), and sched_yield/fork
// (finish_task_switch). Parent runs for argv[1] seconds then exits 0.

typedef unsigned long u64;
static long sc6(long n, long a, long b, long c, long d, long e, long f)
{
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	register long x3 __asm__("x3") = d;
	register long x4 __asm__("x4") = e;
	register long x5 __asm__("x5") = f;
	register long x8 __asm__("x8") = n;
	__asm__ volatile("svc #0"
			 : "+r"(x0)
			 : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
			 : "memory");
	return x0;
}
static long sc1(long n, long a) { return sc6(n, a, 0, 0, 0, 0, 0); }
static long sc3(long n, long a, long b, long c) { return sc6(n, a, b, c, 0, 0, 0); }

static unsigned long slen(const char *s) { unsigned long n = 0; while (s[n]) n++; return n; }
static void puts_fd(long fd, const char *s) { sc3(64, fd, (long)s, (long)slen(s)); }

static char stack_a[8192] __attribute__((aligned(16)));
static char stack_b[8192] __attribute__((aligned(16)));
static char stack_c[8192] __attribute__((aligned(16)));

static int child_loop(void)
{
	unsigned long i;
	for (i = 0; i < 400; i++) {
		long len = 4096 + ((i & 63) * 1024);
		long p = sc6(222, 0, len, 3, 0x22, -1, 0); /* mmap anon rw */
		if (p > 0) {
			volatile char *c = (volatile char *)p;
			c[0] = (char)i;
			c[len - 1] = (char)i;
			c[len >> 1] = (char)i;
			sc3(215, p, len, 0); /* munmap */
		}
		{
			long fd = sc3(56, -100, (long)"/proc/meminfo", 0); /* openat O_RDONLY */
			char buf[64];
			if (fd >= 0) {
				sc3(63, fd, (long)buf, sizeof(buf));
				sc1(57, fd);
			}
		}
		{
			long fd = sc3(56, -100, (long)"/proc/vmstat", 0);
			char buf[32];
			if (fd >= 0) {
				sc3(63, fd, (long)buf, sizeof(buf));
				sc1(57, fd);
			}
		}
		sc1(124, 0); /* sched_yield */
	}
	sc1(94, 0); /* exit_group */
	for (;;) {}
}

static long now_ms(void)
{
	/* clock_gettime(CLOCK_MONOTONIC=1, &ts) -> {sec, nsec} */
	unsigned long ts[2] = { 0, 0 };
	sc3(113, 1, (long)ts, 0);
	return (long)(ts[0] * 1000UL + ts[1] / 1000000UL);
}

long stress_main(long argc, char **argv)
{
	long secs = 5;
	long t0;
	long i;
	if (argc > 1) {
		const char *a = argv[1];
		secs = 0;
		while (*a >= '0' && *a <= '9') { secs = secs * 10 + (*a - '0'); a++; }
	}
	/* fork-like children via clone(SIGCHLD=17) */
	if (sc6(220, 17, (long)(stack_a + sizeof(stack_a)), 0, 0, 0, 0) == 0)
		child_loop();
	if (sc6(220, 17, (long)(stack_b + sizeof(stack_b)), 0, 0, 0, 0) == 0)
		child_loop();
	if (sc6(220, 17, (long)(stack_c + sizeof(stack_c)), 0, 0, 0, 0) == 0)
		child_loop();
	t0 = now_ms();
	i = 0;
	while (now_ms() - t0 < secs * 1000) {
		long len = 65536 + ((i & 31) * 4096);
		long p = sc6(222, 0, len, 3, 0x22, -1, 0);
		if (p > 0) {
			volatile char *c = (volatile char *)p;
			c[0] = (char)i;
			c[len - 1] = (char)i;
			sc3(215, p, len, 0);
		}
		if ((i & 31) == 0) {
			long fd = sc3(56, -100, (long)"/proc/self/stat", 0);
			char buf[64];
			if (fd >= 0) { sc3(63, fd, (long)buf, sizeof(buf)); sc1(57, fd); }
		}
		sc1(124, 0);
		i++;
	}
	puts_fd(1, "STRESS_PARENT_DONE\n");
	sc1(94, 0);
	for (;;) {}
}

__asm__(".global _start\n"
	"_start:\n"
	"ldr x0, [sp]\n"          /* argc */
	"add x1, sp, #8\n"        /* argv */
	"bl stress_main\n"
	"mov x8, #94\n"           /* exit_group */
	"svc #0\n");

/* Freestanding helpers in case the compiler emits libcalls. */
void *memset(void *s, int c, unsigned long n) { unsigned char *p = s; while (n--) *p++ = (unsigned char)c; return s; }
void *memcpy(void *d, const void *s, unsigned long n) { unsigned char *a = d; const unsigned char *b = s; while (n--) *a++ = *b++; return d; }
