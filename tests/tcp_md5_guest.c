/* tcp_md5_guest.c — freestanding aarch64 loopback TCP test for the tcp_md5
 * QEMU gate (raw syscalls, no libc).
 *
 * Usage: tcp_md5_guest <mode>
 *   plain       connect 127.0.0.1:47474 + 4-byte exchange (module active, no keys)
 *   ok          same, keys configured to match on both sides
 *   badkey      client signs with a key that differs from the server key
 *   nomd5       client is not keyed, server is
 *   unexpected  client bound to 127.0.0.2 signs with a key that does not match
 *               the server side (server sees MD5 with no matching key)
 *
 * Prints one line:  guest mode=<m> connect_rc=<r> connected=<0|1> data=<ok|no>
 */
typedef unsigned long u64;
typedef long s64;

static inline long sc(long n, long a, long b, long c, long d, long e, long f)
{
	register long x8 asm("x8") = n;
	register long x0 asm("x0") = a;
	register long x1 asm("x1") = b;
	register long x2 asm("x2") = c;
	register long x3 asm("x3") = d;
	register long x4 asm("x4") = e;
	register long x5 asm("x5") = f;

	asm volatile("svc 0" : "+r"(x0)
		     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
		     : "memory");
	return x0;
}

#define SYS_openat	56
#define SYS_close	57
#define SYS_read	63
#define SYS_write	64
#define SYS_exit_group	94
#define SYS_nanosleep	101
#define SYS_fcntl	25
#define SYS_socket	198
#define SYS_bind	200
#define SYS_listen	201
#define SYS_accept	202
#define SYS_connect	203
#define SYS_sendto	206
#define SYS_recvfrom	207
#define SYS_setsockopt	208

#define AF_INET		2
#define SOCK_STREAM	1
#define SOL_SOCKET	1
#define SO_REUSEADDR	2
#define F_SETFL		4
#define O_NONBLOCK	0x800
#define EAGAINE		(-11)

struct ksockaddr_in {
	unsigned short sin_family;
	unsigned short sin_port;
	unsigned int sin_addr;
	unsigned char zero[8];
};

struct ktimespec {
	long tv_sec;
	long tv_nsec;
};

static long slen(const char *s)
{
	long n = 0;

	while (s[n])
		n++;
	return n;
}

static void puts_(const char *s)
{
	sc(SYS_write, 1, (long)s, slen(s), 0, 0, 0);
}

static void putdec_(long v)
{
	char b[24];
	int i = 0;

	if (v < 0) {
		puts_("-");
		v = -v;
	}
	if (!v)
		b[i++] = '0';
	while (v > 0 && i < 23) {
		b[i++] = (char)('0' + v % 10);
		v /= 10;
	}
	while (i > 0)
		sc(SYS_write, 1, (long)&b[--i], 1, 0, 0, 0);
}

static int streq(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return *a == *b;
}

static unsigned short htons16(unsigned int p)
{
	return (unsigned short)(((p & 0xff) << 8) | ((p >> 8) & 0xff));
}

void start_c(u64 *sp);

__attribute__((naked, noreturn)) void _start(void)
{
	asm volatile("mov x0, sp\n\tb start_c\n");
}

void start_c(u64 *sp)
{
	long argc = (long)sp[0];
	char **argv = (char **)&sp[1];
	const char *mode = argc > 1 ? argv[1] : "plain";
	struct ksockaddr_in sa;
	struct ksockaddr_in csa;
	struct ktimespec ts = { 0, 250000000 };
	struct ktimespec tiny = { 0, 10000000 };
	int i, one = 1;
	long lfd, cfd, sfd, cr, got = -1, got2 = -1;
	char buf[8], buf2[8];
	int rx_ok, tx_ok;

	for (i = 0; i < (int)sizeof(sa); i++)
		((char *)&sa)[i] = 0;
	sa.sin_family = AF_INET;
	sa.sin_port = htons16(47474);
	sa.sin_addr = 0x0100007F;	/* 127.0.0.1 (network order) */

	lfd = sc(SYS_socket, AF_INET, SOCK_STREAM, 0, 0, 0, 0);
	sc(SYS_setsockopt, lfd, SOL_SOCKET, SO_REUSEADDR, (long)&one, 4, 0);
	sc(SYS_bind, lfd, (long)&sa, 16, 0, 0, 0);
	sc(SYS_listen, lfd, 8, 0, 0, 0, 0);

	cfd = sc(SYS_socket, AF_INET, SOCK_STREAM, 0, 0, 0, 0);
	if (streq(mode, "unexpected")) {
		for (i = 0; i < (int)sizeof(csa); i++)
			((char *)&csa)[i] = 0;
		csa.sin_family = AF_INET;
		csa.sin_port = 0;
		csa.sin_addr = 0x0200007F;	/* 127.0.0.2 */
		sc(SYS_bind, cfd, (long)&csa, 16, 0, 0, 0);
	}
	sc(SYS_fcntl, cfd, F_SETFL, O_NONBLOCK, 0, 0, 0);
	cr = sc(SYS_connect, cfd, (long)&sa, 16, 0, 0, 0);

	sc(SYS_nanosleep, (long)&ts, 0, 0, 0, 0, 0);
	sc(SYS_fcntl, lfd, F_SETFL, O_NONBLOCK, 0, 0, 0);
	sfd = sc(SYS_accept, lfd, 0, 0, 0, 0, 0);

	puts_("guest mode=");
	puts_(mode);
	puts_(" connect_rc=");
	putdec_(cr);
	if (sfd < 0) {
		puts_(" connected=0 data=no\n");
		sc(SYS_exit_group, 0, 0, 0, 0, 0, 0);
	}
	puts_(" connected=1");

	/* client -> server "ping" */
	sc(SYS_sendto, cfd, (long)"ping", 4, 0, 0, 0);
	for (i = 0; i < 100; i++) {
		got = sc(SYS_recvfrom, sfd, (long)buf, 4, 0, 0, 0);
		if (got == 4)
			break;
		sc(SYS_nanosleep, (long)&tiny, 0, 0, 0, 0, 0);
	}
	rx_ok = (got == 4 && buf[0] == 'p' && buf[1] == 'i' &&
		 buf[2] == 'n' && buf[3] == 'g');

	/* server -> client "pong" */
	sc(SYS_sendto, sfd, (long)"pong", 4, 0, 0, 0);
	for (i = 0; i < 100; i++) {
		got2 = sc(SYS_recvfrom, cfd, (long)buf2, 4, 0, 0, 0);
		if (got2 == 4)
			break;
		sc(SYS_nanosleep, (long)&tiny, 0, 0, 0, 0, 0);
	}
	tx_ok = (got2 == 4 && buf2[0] == 'p' && buf2[1] == 'o' &&
		 buf2[2] == 'n' && buf2[3] == 'g');

	if (rx_ok && tx_ok)
		puts_(" data=ok\n");
	else
		puts_(" data=no\n");
	sc(SYS_close, sfd, 0, 0, 0, 0, 0);
	sc(SYS_close, cfd, 0, 0, 0, 0, 0);
	sc(SYS_close, lfd, 0, 0, 0, 0, 0);
	sc(SYS_exit_group, 0, 0, 0, 0, 0, 0);
}
