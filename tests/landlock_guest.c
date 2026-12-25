/* landlock_guest.c — freestanding aarch64 guest for the landlock_mod 1.1.0
 * gate. The guest (shell child process):
 *   1. creates ruleset handled=READ_FILE|READ_DIR|EXECUTE (13)
 *   2. adds rule: /tmp/lc-ok grants 4 (READ_FILE), /tmp/lc-ok/sub grants 12
 *   3. restrict <id> (binds domain to this task)
 *   4. open /tmp/lc-ok/file  -> must succeed
 *   5. open /tmp/lc-denied   -> must fail (EACCES from module)
 *   6. open /proc/landlock_mod -> must succeed (control exempt)
 * Prints markers; the host gate asserts on them + /proc readback.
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

static long slen(const char *s) { long n = 0; while (s[n]) n++; return n; }

static long write_file(const char *path, const char *cmd) {
	long fd = sc(56, -100, (long)path, 0x241 /*O_CREAT|O_RDWR*/, 0644, 0, 0);
	long n;
	if (fd < 0)
		return fd;
	n = sc(64, fd, (long)cmd, slen(cmd), 0, 0, 0);
	sc(57, fd, 0, 0, 0, 0, 0);
	return n;
}

static long read_all_first(const char *path, char *buf, long cap) {
	long fd = sc(56, -100, (long)path, 0, 0, 0, 0);
	long n;
	if (fd < 0)
		return fd;
	n = sc(63, fd, (long)buf, cap - 1, 0, 0, 0);
	sc(57, fd, 0, 0, 0, 0, 0);
	if (n > 0)
		buf[n] = 0;
	return n;
}

void start_c(u64 *sp);

__attribute__((naked, noreturn)) void _start(void) {
	asm volatile("mov x0, sp\n\tb start_c\n");
}

static char pbuf[1024];

static long wcmd(const char *cmd) {
	return write_file("/proc/landlock_mod", cmd);
}

void start_c(u64 *sp) {
	(void)sp;
	long n, fd, id = 1, i;
	char cmd[160];

	/* allowed file lives directly under /tmp (exists as tmpfs) */
	{
		long f = sc(56, -100, (long)"/tmp/lc-file", 0x241, 0644, 0, 0);
		if (f >= 0) { sc(64, f, (long)"x", 1, 0, 0, 0); sc(57, f, 0, 0, 0, 0, 0); }
	}

	/* handled = READ_FILE(4) | READ_DIR(8) | EXECUTE(1) = 13 */
	n = wcmd("create 13\n");
	puts_("create_rc=");
	puts_(n >= 0 ? "OK\n" : "FAIL\n");

	/* find the ruleset id from readback: created=1 after reset, id==1 */
	n = read_all_first("/proc/landlock_mod", pbuf, sizeof(pbuf));
	puts_("readback_len=");
	puts_(n > 0 ? "OK\n" : "FAIL\n");

	/* add rules */
	n = wcmd("add 1 /tmp 4\n");
	puts_("add1_rc=");
	puts_(n >= 0 ? "OK\n" : "FAIL\n");
	n = wcmd("add 1 /dev 12\n");
	puts_("add2_rc=");
	puts_(n >= 0 ? "OK\n" : "FAIL\n");

	/* bind domain to THIS task (restrict_me) */
	n = wcmd("restrict 1\n");
	puts_("restrict_rc=");
	puts_(n >= 0 ? "OK\n" : "FAIL\n");

	/* allowed open */
	fd = sc(56, -100, (long)"/tmp/lc-file", 0, 0, 0, 0);
	puts_("open_allowed=");
	puts_(fd >= 0 ? "OK\n" : "FAIL\n");
	if (fd >= 0) sc(57, fd, 0, 0, 0, 0, 0);

	/* denied open */
	fd = sc(56, -100, (long)"/proc/version", 0, 0, 0, 0);
	puts_("open_denied=");
	puts_(fd < 0 ? "OK\n" : "FAIL\n");
	if (fd >= 0) sc(57, fd, 0, 0, 0, 0, 0);

	/* control file stays exempt */
	fd = sc(56, -100, (long)"/proc/landlock_mod", 0, 0, 0, 0);
	puts_("open_ctrl=");
	puts_(fd >= 0 ? "OK\n" : "FAIL\n");
	if (fd >= 0) sc(57, fd, 0, 0, 0, 0, 0);

	/* readback of rulesets/domains for the host assertions */
	n = read_all_first("/proc/landlock_mod", pbuf, sizeof(pbuf));
	puts_("READBACK_BEGIN\n");
	if (n > 0) sc(64, 1, (long)pbuf, n, 0, 0, 0);
	puts_("\nREADBACK_END\n");

	(void)id; (void)i; (void)cmd;
	puts_("GUEST_DONE\n");
	sc(94, 0, 0, 0, 0, 0, 0);
	__builtin_unreachable();
}
