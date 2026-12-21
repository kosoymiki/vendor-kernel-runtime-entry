// tcp_track — F-009 (TCP-AO/net) observability for BACKPORT-7.4.
//
// 5.10 vendor has classic TCP but no TCP-AO. This module hooks the two
// connection-path entry points (tcp_v4_connect, inet_csk_accept) and counts
// attempts/accepts with last socket pointers — the measured baseline for a
// future TCP-AO/net source port. No packets or decisions are altered.
//
// Control surface: read /proc/tcp_track; write "0" to reset counters.
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/atomic.h>

typedef unsigned long (*kallsyms_fn)(const char *);
typedef struct proc_dir_entry *(*proc_create_fn)(const char *, umode_t,
	struct proc_dir_entry *, const struct proc_ops *);
typedef void (*proc_remove_fn)(struct proc_dir_entry *);
typedef long (*srb_fn)(void __user *, size_t, loff_t *, const void *, size_t);
typedef long (*swb_fn)(void *, size_t, loff_t *, const void __user *, size_t);

static kallsyms_fn kln_fn;
static proc_remove_fn k_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *pde;

static atomic_long_t c_connect = ATOMIC_LONG_INIT(0);
static atomic_long_t c_accept = ATOMIC_LONG_INIT(0);
static atomic_long_t c_rcv = ATOMIC_LONG_INIT(0);
static atomic_long_t c_md5 = ATOMIC_LONG_INIT(0);
static atomic_long_t c_unresolved = ATOMIC_LONG_INIT(0);
static unsigned long last_conn_sk, last_accept_sk;
static int reg_conn, reg_accept, reg_rcv, reg_md5;
static struct kprobe kp_conn, kp_accept, kp_rcv, kp_md5;

static char kbuf[512];
static char *kp, *kend = kbuf + sizeof(kbuf) - 1;
static DEFINE_MUTEX(kbuf_lock);
static void putc(char c) { if (kp < kend) *kp++ = c; *kp = 0; }
static void put(const char *s) { while (*s) putc(*s++); }
static void puthex(unsigned long v)
{
	int sh, st = 0;
	put("0x");
	for (sh = (int)(sizeof(unsigned long) * 8) - 4; sh >= 0; sh -= 4) {
		unsigned n = (v >> sh) & 0xf;
		char c = n < 10 ? ('0' + n) : ('a' + n - 10);
		if (!st && c == '0' && sh) continue;
		st = 1; putc(c);
	}
}
static void putdec(long v)
{
	unsigned long u = v < 0 ? (unsigned long)-v : (unsigned long)v, d = 1;
	if (v < 0) putc('-');
	while (u / d >= 10) d *= 10;
	while (d) { putc(('0' + (u / d) % 10)); d /= 10; }
}

static unsigned long sym_addr(const char *name)
{
	struct kprobe k = { .symbol_name = name };
	unsigned long a = 0;
	if (register_kprobe(&k) == 0) { a = (unsigned long)k.addr; unregister_kprobe(&k); }
	return a;
}
static unsigned long kln(const char *name) { return kln_fn ? kln_fn(name) : sym_addr(name); }

static int h_conn(struct kprobe *p, struct pt_regs *r)
{
	atomic_long_inc(&c_connect);
	last_conn_sk = (unsigned long)r->regs[0];
	return 0;
}
static int h_accept(struct kprobe *p, struct pt_regs *r)
{
	atomic_long_inc(&c_accept);
	last_accept_sk = (unsigned long)r->regs[0];
	return 0;
}
static int h_rcv(struct kprobe *p, struct pt_regs *r)
{
	atomic_long_inc(&c_rcv);
	return 0;
}
static int h_md5(struct kprobe *p, struct pt_regs *r)
{
	atomic_long_inc(&c_md5);
	return 0;
}

static int reg_one(struct kprobe *kp, const char *sym, kprobe_pre_handler_t h)
{
	unsigned long a = kln(sym);
	if (!a) {
		pr_err("tcp_track: %s unresolved\n", sym);
		atomic_long_inc(&c_unresolved);
		return 0;
	}
	kp->addr = (kprobe_opcode_t *)a;
	kp->pre_handler = h;
	if (register_kprobe(kp)) {
		pr_err("tcp_track: %s register failed\n", sym);
		return 0;
	}
	return 1;
}

static ssize_t t_read(struct file *f, char __user *buf, size_t len, loff_t *off)
{
	(void)f;
	mutex_lock(&kbuf_lock);
	kp = kbuf;
	put("tcp_track connects="); putdec((long)atomic_long_read(&c_connect));
	put(" accepts="); putdec((long)atomic_long_read(&c_accept));
	put(" rcvs="); putdec((long)atomic_long_read(&c_rcv));
	put(" md5="); putdec((long)atomic_long_read(&c_md5));
	put(" unresolved="); putdec((long)atomic_long_read(&c_unresolved));
	put("\nlast_conn_sk="); puthex(last_conn_sk);
	put(" last_accept_sk="); puthex(last_accept_sk);
	put("\nhooks conn="); putdec(reg_conn);
	put(" accept="); putdec(reg_accept);
	put(" rcv="); putdec(reg_rcv);
	put(" md5="); putdec(reg_md5);
	put("\nwrite 0=reset counters\n");
	if (!k_srb) { mutex_unlock(&kbuf_lock); return -EIO; }
	{
		long ret = k_srb(buf, len, off, kbuf, (size_t)(kp - kbuf));
		mutex_unlock(&kbuf_lock);
		return ret;
	}
}

static ssize_t t_write(struct file *f, const char __user *ubuf, size_t len, loff_t *pp)
{
	char tmp[8]; long n;
	(void)f;
	if (!k_swb) return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0) return (ssize_t)len;
	if ((size_t)n < (size_t)len) return -EINVAL; /* overlong proc write line */
	tmp[n] = 0;
	if (tmp[0] == '0') {
		atomic_long_set(&c_connect, 0);
		atomic_long_set(&c_accept, 0);
		atomic_long_set(&c_rcv, 0);
		atomic_long_set(&c_md5, 0);
		last_conn_sk = last_accept_sk = 0;
	}
	return (ssize_t)len;
}

static const struct proc_ops t_pops = { .proc_read = t_read, .proc_write = t_write };

static int __init tcpt_init(void)
{
	proc_create_fn pcreate;
	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) { pr_err("tcp_track: no kallsyms_lookup_name\n"); return -ENOENT; }
	k_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");
	reg_conn = reg_one(&kp_conn, "tcp_v4_connect", h_conn);
	reg_accept = reg_one(&kp_accept, "inet_csk_accept", h_accept);
	reg_rcv = reg_one(&kp_rcv, "tcp_v4_do_rcv", h_rcv);
	reg_md5 = reg_one(&kp_md5, "tcp_md5_hash", h_md5);
	if (pcreate && k_srb)
		pde = pcreate("tcp_track", 0644, NULL, &t_pops);
	pr_err("tcp_track: ready hooks conn=%d accept=%d proc=%d\n",
	       reg_conn, reg_accept, pde != NULL);
	return 0;
}

static void __exit tcpt_exit(void)
{
	if (reg_conn) unregister_kprobe(&kp_conn);
	if (reg_accept) unregister_kprobe(&kp_accept);
	if (reg_rcv) unregister_kprobe(&kp_rcv);
	if (reg_md5) unregister_kprobe(&kp_md5);
	if (pde && k_remove) k_remove(pde);
	pr_err("tcp_track: exit\n");
}

module_init(tcpt_init);
module_exit(tcpt_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-009 TCP connect/accept counters via kprobes (BACKPORT-7.4 TCP-AO baseline)");
MODULE_AUTHOR("h2");
