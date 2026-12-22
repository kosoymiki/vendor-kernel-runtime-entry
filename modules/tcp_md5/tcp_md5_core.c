// tcp_md5 — F-009: own TCP MD5SIG (RFC 2385) implementation for IPv4 that
// works although the reference kernel is built with CONFIG_TCP_MD5SIG=n.
//
// What is ported from the newest 7.4 sources:
//   * lib/crypto/md5.c + include/crypto/md5.h: the md5_ctx synchronous MD5
//     (md5_block/md5_blocks/md5_init/md5_update/md5_final) — 7.4 replaced the
//     old crypto ahash md5sig_pool with this direct implementation;
//   * net/ipv4/tcp_output.c: tcp_established_options(), tcp_syn_options(),
//     tcp_synack_options() and tcp_options_write() with the 7.4 MD5 option
//     handling (OPTION_MD5 first, TS disabled on SYN when MD5 is present,
//     SACK block space accounting, SYN-ACK tstamp_ok/sack_ok rule);
//   * net/ipv4/tcp_ipv4.c: tcp_v4_md5_hash_headers() (pseudo header + tcphdr
//     copy with check=0), tcp_v4_md5_hash_skb() (pseudo + header + payload +
//     key, 7.4 hashes the key bytes without a keylen prefix), the reset
//     signing path of tcp_v4_send_reset(), the ACK signing path of
//     tcp_v4_send_ack(), and tcp_v4_send_synack();
//   * net/ipv4/tcp.c: tcp_md5_hash_skb_data() / tcp_md5_hash_key() hashing
//     order and tcp_inbound_hash()/tcp_inbound_md5_hash() drop rules
//     (bad auth option header, key without MD5 option, MD5 option without
//     key, digest mismatch) plus tcp_do_parse_auth_options();
//   * tcp_output.c __tcp_transmit_skb(): sk_nocaps_add(sk, NETIF_F_GSO_MASK)
//     when an MD5 key applies (GSO is disabled for signed sockets).
//
// Kernel-ABI adaptation: the vendor 5.10 callers keep their 5.10 signatures
// and the 5.10 struct tcp_out_options layout; the option builders, option
// writer, send_check, send_synack, send_reset and send_ack are installed as
// prologue trampolines (copied leading non-PC-relative instructions in a
// module_alloc page + a branch back) using aarch64_insn_patch_text(), which
// runs inside stop_machine_cpuslocked() and is therefore SMP-safe. Every
// wrapper delegates to the untouched original while the module is not
// enabled, so the module is inert until "enable" is written to /proc/tcp_md5.
//
// Key model: a small RCU-free spinlocked table keyed by
//   (local TCP port | *, optional local IPv4, peer IPv4/prefixlen, key 1..80)
// which stands in for the per-socket tcp_md5sig_key list (the 5.10 struct
// tcp_sock has no md5sig_info field when CONFIG_TCP_MD5SIG=n, so a module
// cannot store keys in the socket). Lookups happen by tuple:
//   * TX options/digest: (inet_sport, inet_saddr, inet_daddr) of the socket,
//     SYN-ACK: (ir_num, ir_loc_addr, ir_rmt_addr) of the request_sock;
//   * RX verify (netfilter NF_INET_LOCAL_IN): (th->dest, iph->daddr,
//     iph->saddr) of the incoming segment;
//   * RST/ACK replies: (th->dest, iph->daddr, iph->saddr) of the segment
//     that triggered the reply.
// Best-match score = laddr_set*4 + lport_set*2 + prefixlen.
//
// Scope: IPv4 only (like the F-009 net/ipv4 focus); CONFIG_SMC / CONFIG_MPTCP
// are not set on the reference kernel, so the kernel's smc_/mptcp_ option
// blocks are compile-time no-ops and are not compiled into the port. cgroup
// BPF header-option programs are handled by delegating to the original
// kernel option builder when no MD5 key applies to the socket, and the
// conflict (BPF hdr-opt flag + MD5 key on one socket) is counted.
//
// Control surface (/proc/tcp_md5, 0600):
//   echo enable            -> install + patch the trampolines, register the
//                             LOCAL_IN netfilter verify hook (needs
//                             insmod tcp_md5.allow_patch=1)
//   echo disable           -> stop checking/signing, unpatch everything
//   echo add <lport|*> [<laddr>] <raddr>[/<prefix>] <key|hex:...> >
//   echo del <lport|*> [<laddr>] <raddr>[/<prefix>] >
//   echo flush             -> drop all keys
//   echo 0                 -> reset counters
//   cat  /proc/tcp_md5     -> state, counters, hook table, keys
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/kprobes.h>
#include <linux/atomic.h>
#include <linux/fs.h>
#include <linux/err.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/inet.h>
#include <linux/filter.h>
#include <linux/jump_label.h>
#include <linux/ktime.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/percpu.h>
#include <linux/tcp.h>
#include <net/tcp.h>
#include <net/sock.h>
#include <net/inet_sock.h>
#include <net/inet_connection_sock.h>
#include <net/inet_timewait_sock.h>
#include <net/request_sock.h>
#include <net/dst.h>
#include <net/route.h>
#include <net/net_namespace.h>
#include <net/netns/ipv4.h>
#include <net/ip.h>
#include <net/checksum.h>
#include <net/inet_ecn.h>
#include <net/flow.h>
#include <net/mptcp.h>

/* ---------------------------------------------------------------------- */
/* MD5 core — port of 7.4 lib/crypto/md5.c + include/crypto/md5.h          */
/* ---------------------------------------------------------------------- */

#define TMD5_DIGEST_SIZE	16
#define TMD5_BLOCK_SIZE		64
#define TMD5_BLOCK_WORDS	16
#define TMD5_HASH_WORDS		4

#define TMD5_H0	0x67452301U
#define TMD5_H1	0xefcdab89U
#define TMD5_H2	0x98badcfeU
#define TMD5_H3	0x10325476U

struct tmd5_block_state {
	u32 h[TMD5_HASH_WORDS];
};

struct tmd5_ctx {
	struct tmd5_block_state state;
	u64 bytecount;
	u8 buf[TMD5_BLOCK_SIZE] __aligned(__alignof__(u64));
};

static const struct tmd5_block_state tmd5_iv = {
	.h = { TMD5_H0, TMD5_H1, TMD5_H2, TMD5_H3 },
};

#define TMD5_F1(x, y, z) (z ^ (x & (y ^ z)))
#define TMD5_F2(x, y, z) TMD5_F1(z, x, y)
#define TMD5_F3(x, y, z) (x ^ y ^ z)
#define TMD5_F4(x, y, z) (y ^ (x | ~z))

#define TMD5_STEP(f, w, x, y, z, in, s) \
	(w += f(x, y, z) + in, w = rol32(w, s) + x)

static void tmd5_block(struct tmd5_block_state *state,
		       const u8 data[TMD5_BLOCK_SIZE])
{
	u32 in[TMD5_BLOCK_WORDS];
	u32 a, b, c, d;
	int i;

	memcpy(in, data, TMD5_BLOCK_SIZE);
	for (i = 0; i < TMD5_BLOCK_WORDS; i++)
		in[i] = le32_to_cpu((__force __le32)in[i]);

	a = state->h[0];
	b = state->h[1];
	c = state->h[2];
	d = state->h[3];

	TMD5_STEP(TMD5_F1, a, b, c, d, in[0] + 0xd76aa478U, 7);
	TMD5_STEP(TMD5_F1, d, a, b, c, in[1] + 0xe8c7b756U, 12);
	TMD5_STEP(TMD5_F1, c, d, a, b, in[2] + 0x242070dbU, 17);
	TMD5_STEP(TMD5_F1, b, c, d, a, in[3] + 0xc1bdceeeU, 22);
	TMD5_STEP(TMD5_F1, a, b, c, d, in[4] + 0xf57c0fafU, 7);
	TMD5_STEP(TMD5_F1, d, a, b, c, in[5] + 0x4787c62aU, 12);
	TMD5_STEP(TMD5_F1, c, d, a, b, in[6] + 0xa8304613U, 17);
	TMD5_STEP(TMD5_F1, b, c, d, a, in[7] + 0xfd469501U, 22);
	TMD5_STEP(TMD5_F1, a, b, c, d, in[8] + 0x698098d8U, 7);
	TMD5_STEP(TMD5_F1, d, a, b, c, in[9] + 0x8b44f7afU, 12);
	TMD5_STEP(TMD5_F1, c, d, a, b, in[10] + 0xffff5bb1U, 17);
	TMD5_STEP(TMD5_F1, b, c, d, a, in[11] + 0x895cd7beU, 22);
	TMD5_STEP(TMD5_F1, a, b, c, d, in[12] + 0x6b901122U, 7);
	TMD5_STEP(TMD5_F1, d, a, b, c, in[13] + 0xfd987193U, 12);
	TMD5_STEP(TMD5_F1, c, d, a, b, in[14] + 0xa679438eU, 17);
	TMD5_STEP(TMD5_F1, b, c, d, a, in[15] + 0x49b40821U, 22);

	TMD5_STEP(TMD5_F2, a, b, c, d, in[1] + 0xf61e2562U, 5);
	TMD5_STEP(TMD5_F2, d, a, b, c, in[6] + 0xc040b340U, 9);
	TMD5_STEP(TMD5_F2, c, d, a, b, in[11] + 0x265e5a51U, 14);
	TMD5_STEP(TMD5_F2, b, c, d, a, in[0] + 0xe9b6c7aaU, 20);
	TMD5_STEP(TMD5_F2, a, b, c, d, in[5] + 0xd62f105dU, 5);
	TMD5_STEP(TMD5_F2, d, a, b, c, in[10] + 0x02441453U, 9);
	TMD5_STEP(TMD5_F2, c, d, a, b, in[15] + 0xd8a1e681U, 14);
	TMD5_STEP(TMD5_F2, b, c, d, a, in[4] + 0xe7d3fbc8U, 20);
	TMD5_STEP(TMD5_F2, a, b, c, d, in[9] + 0x21e1cde6U, 5);
	TMD5_STEP(TMD5_F2, d, a, b, c, in[14] + 0xc33707d6U, 9);
	TMD5_STEP(TMD5_F2, c, d, a, b, in[3] + 0xf4d50d87U, 14);
	TMD5_STEP(TMD5_F2, b, c, d, a, in[8] + 0x455a14edU, 20);
	TMD5_STEP(TMD5_F2, a, b, c, d, in[13] + 0xa9e3e905U, 5);
	TMD5_STEP(TMD5_F2, d, a, b, c, in[2] + 0xfcefa3f8U, 9);
	TMD5_STEP(TMD5_F2, c, d, a, b, in[7] + 0x676f02d9U, 14);
	TMD5_STEP(TMD5_F2, b, c, d, a, in[12] + 0x8d2a4c8aU, 20);

	TMD5_STEP(TMD5_F3, a, b, c, d, in[5] + 0xfffa3942U, 4);
	TMD5_STEP(TMD5_F3, d, a, b, c, in[8] + 0x8771f681U, 11);
	TMD5_STEP(TMD5_F3, c, d, a, b, in[11] + 0x6d9d6122U, 16);
	TMD5_STEP(TMD5_F3, b, c, d, a, in[14] + 0xfde5380cU, 23);
	TMD5_STEP(TMD5_F3, a, b, c, d, in[1] + 0xa4beea44U, 4);
	TMD5_STEP(TMD5_F3, d, a, b, c, in[4] + 0x4bdecfa9U, 11);
	TMD5_STEP(TMD5_F3, c, d, a, b, in[7] + 0xf6bb4b60U, 16);
	TMD5_STEP(TMD5_F3, b, c, d, a, in[10] + 0xbebfbc70U, 23);
	TMD5_STEP(TMD5_F3, a, b, c, d, in[13] + 0x289b7ec6U, 4);
	TMD5_STEP(TMD5_F3, d, a, b, c, in[0] + 0xeaa127faU, 11);
	TMD5_STEP(TMD5_F3, c, d, a, b, in[3] + 0xd4ef3085U, 16);
	TMD5_STEP(TMD5_F3, b, c, d, a, in[6] + 0x04881d05U, 23);
	TMD5_STEP(TMD5_F3, a, b, c, d, in[9] + 0xd9d4d039U, 4);
	TMD5_STEP(TMD5_F3, d, a, b, c, in[12] + 0xe6db99e5U, 11);
	TMD5_STEP(TMD5_F3, c, d, a, b, in[15] + 0x1fa27cf8U, 16);
	TMD5_STEP(TMD5_F3, b, c, d, a, in[2] + 0xc4ac5665U, 23);

	TMD5_STEP(TMD5_F4, a, b, c, d, in[0] + 0xf4292244U, 6);
	TMD5_STEP(TMD5_F4, d, a, b, c, in[7] + 0x432aff97U, 10);
	TMD5_STEP(TMD5_F4, c, d, a, b, in[14] + 0xab9423a7U, 15);
	TMD5_STEP(TMD5_F4, b, c, d, a, in[5] + 0xfc93a039U, 21);
	TMD5_STEP(TMD5_F4, a, b, c, d, in[12] + 0x655b59c3U, 6);
	TMD5_STEP(TMD5_F4, d, a, b, c, in[3] + 0x8f0ccc92U, 10);
	TMD5_STEP(TMD5_F4, c, d, a, b, in[10] + 0xffeff47dU, 15);
	TMD5_STEP(TMD5_F4, b, c, d, a, in[1] + 0x85845dd1U, 21);
	TMD5_STEP(TMD5_F4, a, b, c, d, in[8] + 0x6fa87e4fU, 6);
	TMD5_STEP(TMD5_F4, d, a, b, c, in[15] + 0xfe2ce6e0U, 10);
	TMD5_STEP(TMD5_F4, c, d, a, b, in[6] + 0xa3014314U, 15);
	TMD5_STEP(TMD5_F4, b, c, d, a, in[13] + 0x4e0811a1U, 21);
	TMD5_STEP(TMD5_F4, a, b, c, d, in[4] + 0xf7537e82U, 6);
	TMD5_STEP(TMD5_F4, d, a, b, c, in[11] + 0xbd3af235U, 10);
	TMD5_STEP(TMD5_F4, c, d, a, b, in[2] + 0x2ad7d2bbU, 15);
	TMD5_STEP(TMD5_F4, b, c, d, a, in[9] + 0xeb86d391U, 21);

	state->h[0] += a;
	state->h[1] += b;
	state->h[2] += c;
	state->h[3] += d;
}

static void tmd5_blocks(struct tmd5_block_state *state, const u8 *data,
			size_t nblocks)
{
	do {
		tmd5_block(state, data);
		data += TMD5_BLOCK_SIZE;
	} while (--nblocks);
}

static void tmd5_init(struct tmd5_ctx *ctx)
{
	ctx->state = tmd5_iv;
	ctx->bytecount = 0;
}

static void tmd5_update(struct tmd5_ctx *ctx, const u8 *data, size_t len)
{
	size_t partial = ctx->bytecount % TMD5_BLOCK_SIZE;

	ctx->bytecount += len;
	if (partial + len >= TMD5_BLOCK_SIZE) {
		size_t nblocks;

		if (partial) {
			size_t l = TMD5_BLOCK_SIZE - partial;

			memcpy(&ctx->buf[partial], data, l);
			data += l;
			len -= l;
			tmd5_blocks(&ctx->state, ctx->buf, 1);
		}
		nblocks = len / TMD5_BLOCK_SIZE;
		len %= TMD5_BLOCK_SIZE;
		if (nblocks) {
			tmd5_blocks(&ctx->state, data, nblocks);
			data += nblocks * TMD5_BLOCK_SIZE;
		}
		partial = 0;
	}
	if (len)
		memcpy(&ctx->buf[partial], data, len);
}

static void tmd5_wipe(void *p, size_t len)
{
	volatile u8 *v = (volatile u8 *)p;

	while (len--)
		*v++ = 0;
}

static void tmd5_final(struct tmd5_ctx *ctx, u8 out[TMD5_DIGEST_SIZE])
{
	u64 bitcount = ctx->bytecount << 3;
	size_t partial = ctx->bytecount % TMD5_BLOCK_SIZE;
	int i;

	ctx->buf[partial++] = 0x80;
	if (partial > TMD5_BLOCK_SIZE - 8) {
		memset(&ctx->buf[partial], 0, TMD5_BLOCK_SIZE - partial);
		tmd5_blocks(&ctx->state, ctx->buf, 1);
		partial = 0;
	}
	memset(&ctx->buf[partial], 0, TMD5_BLOCK_SIZE - 8 - partial);
	*(__le64 *)&ctx->buf[TMD5_BLOCK_SIZE - 8] = cpu_to_le64(bitcount);
	tmd5_blocks(&ctx->state, ctx->buf, 1);

	for (i = 0; i < TMD5_HASH_WORDS; i++)
		ctx->state.h[i] = cpu_to_le32(ctx->state.h[i]);
	memcpy(out, ctx->state.h, TMD5_DIGEST_SIZE);
	tmd5_wipe(ctx, sizeof(*ctx));
}

/* ---------------------------------------------------------------------- */
/* Key record shared by the hashing helpers and the key table             */
/* ---------------------------------------------------------------------- */

#define TMD5_MAX_KEYS	64

struct tmd5_key {
	u8 used;
	u8 laddr_set;
	u8 lport_set;
	u8 prefixlen;
	__be32 laddr;
	__be32 raddr;
	__be32 mask;
	u16 lport;		/* host order */
	u8 keylen;
	u8 key[TCP_MD5SIG_MAXKEYLEN];
};

/* ---------------------------------------------------------------------- */
/* MD5 signature helpers — port of 7.4 net/ipv4/{tcp_ipv4.c,tcp.c}         */
/* ---------------------------------------------------------------------- */

struct tmd5_pseudohdr {
	__be32 saddr;
	__be32 daddr;
	u8 pad;
	u8 protocol;
	__be16 len;
} __packed;

/* 7.4 tcp_v4_md5_hash_headers(ctx, daddr, saddr, th, nbytes). */
static void tmd5_hash_headers(struct tmd5_ctx *ctx, __be32 daddr, __be32 saddr,
			      const struct tcphdr *th, int nbytes)
{
	struct {
		struct tmd5_pseudohdr ip;
		struct tcphdr tcp;
	} h;

	h.ip.saddr = saddr;
	h.ip.daddr = daddr;
	h.ip.pad = 0;
	h.ip.protocol = IPPROTO_TCP;
	h.ip.len = cpu_to_be16((u16)nbytes);
	h.tcp = *th;
	h.tcp.check = 0;
	tmd5_update(ctx, (const u8 *)&h, sizeof(h.ip) + sizeof(h.tcp));
}

/* 7.4 tcp_md5_hash_key(ctx, key): the key bytes only (no keylen prefix). */
static void tmd5_hash_key(struct tmd5_ctx *ctx, const struct tmd5_key *key)
{
	u8 keylen = READ_ONCE(key->keylen);

	tmd5_update(ctx, key->key, keylen);
}

/* 7.4 tcp_md5_hash_skb_data(ctx, skb, header_len) for the byte range
 * [offset, offset + len) of the skb (linear + frags + frag_list). */
static int tmd5_hash_payload(struct tmd5_ctx *ctx, const struct sk_buff *skb,
			     unsigned int offset, unsigned int len)
{
	u8 tmp[160];
	unsigned int done = 0;

	while (done < len) {
		unsigned int n = min_t(unsigned int, len - done, sizeof(tmp));

		if (skb_copy_bits(skb, (int)(offset + done), tmp, (int)n))
			return -EFAULT;
		tmd5_update(ctx, tmp, n);
		done += n;
	}
	return 0;
}

/* 7.4 tcp_v4_md5_hash_hdr(): reply header only (no payload). */
static void tmd5_hash_hdr(u8 out[TMD5_DIGEST_SIZE], const struct tmd5_key *key,
			  __be32 daddr, __be32 saddr, const struct tcphdr *th)
{
	struct tmd5_ctx ctx;

	tmd5_init(&ctx);
	tmd5_hash_headers(&ctx, daddr, saddr, th, th->doff << 2);
	tmd5_hash_key(&ctx, key);
	tmd5_final(&ctx, out);
}

/* 7.4 tcp_do_parse_auth_options() MD5 part. Returns 0 and sets *md5_hash to
 * the 16-byte digest location inside the header (or NULL), -EINVAL on a
 * malformed option, -EEXIST on a duplicated MD5 option. */
static int tmd5_parse_options(const struct tcphdr *th, const u8 **md5_hash)
{
	int length = (th->doff << 2) - (int)sizeof(*th);
	const u8 *ptr = (const u8 *)(th + 1);
	unsigned int minlen = TCPOLEN_MD5SIG;

	*md5_hash = NULL;
	while (length >= (int)minlen) {
		int opcode = *ptr++;
		int opsize;

		switch (opcode) {
		case TCPOPT_EOL:
			return 0;
		case TCPOPT_NOP:
			length--;
			continue;
		default:
			opsize = *ptr++;
			if (opsize < 2 || opsize > length)
				return -EINVAL;
			if (opcode == TCPOPT_MD5SIG) {
				if (opsize != TCPOLEN_MD5SIG)
					return -EINVAL;
				if (*md5_hash)
					return -EEXIST;
				*md5_hash = ptr;
			}
		}
		ptr += opsize - 2;
		length -= opsize;
	}
	return 0;
}

static int tmd5_memneq(const u8 *a, const u8 *b, size_t len)
{
	u8 diff = 0;
	size_t i;

	for (i = 0; i < len; i++)
		diff |= a[i] ^ b[i];
	return diff != 0;
}

/* ---------------------------------------------------------------------- */
/* Key table                                                              */
/* ---------------------------------------------------------------------- */

static struct tmd5_key tmd5_keys[TMD5_MAX_KEYS];
static DEFINE_SPINLOCK(tmd5_key_lock);

/* Best-match lookup by (local addr, local port host order, peer addr). */
static int tmd5_key_lookup(__be32 laddr, u16 lport, __be32 raddr,
			   struct tmd5_key *out)
{
	unsigned long flags;
	int i, best = -1, best_score = -1;

	spin_lock_irqsave(&tmd5_key_lock, flags);
	for (i = 0; i < TMD5_MAX_KEYS; i++) {
		struct tmd5_key *k = &tmd5_keys[i];
		int score;

		if (!k->used)
			continue;
		if (k->laddr_set && k->laddr != laddr)
			continue;
		if (k->lport_set && k->lport != lport)
			continue;
		if ((raddr & k->mask) != (k->raddr & k->mask))
			continue;
		score = (k->laddr_set ? 4 : 0) + (k->lport_set ? 2 : 0) +
			(int)k->prefixlen;
		if (score > best_score) {
			best_score = score;
			best = i;
		}
	}
	if (best >= 0 && out)
		*out = tmd5_keys[best];
	spin_unlock_irqrestore(&tmd5_key_lock, flags);
	return best >= 0;
}

static int tmd5_key_for_sk(const struct sock *sk, struct tmd5_key *out)
{
	const struct inet_sock *inet;

	if (!sk || sk->sk_family != AF_INET)
		return 0;
	inet = inet_sk(sk);
	return tmd5_key_lookup(inet->inet_saddr, ntohs(inet->inet_sport),
			       inet->inet_daddr, out);
}

static int tmd5_key_for_rsk(const struct request_sock *req, struct tmd5_key *out)
{
	const struct inet_request_sock *ireq = inet_rsk(req);

	return tmd5_key_lookup(ireq->ir_loc_addr, ireq->ir_num,
			       ireq->ir_rmt_addr, out);
}

/* ---------------------------------------------------------------------- */
/* Counters, hook table, trampoline infrastructure                        */
/* ---------------------------------------------------------------------- */

static atomic_long_t c_tx_signed, c_tx_nokey, c_tx_fail;
static atomic_long_t c_rx_ok, c_rx_bad, c_rx_missing, c_rx_unexpected;
static atomic_long_t c_rx_badhdr, c_rst_signed, c_ack_signed;
static atomic_long_t c_bpf_delegated, c_bpf_conflict;
static atomic_long_t c_digest_lookup_miss;

enum tmd5_hooks {
	TMD5_H_EST = 0,
	TMD5_H_SYN,
	TMD5_H_SYNACK,
	TMD5_H_OPTS_WRITE,
	TMD5_H_SEND_CHECK,
	TMD5_H_SEND_SYNACK,
	TMD5_H_SEND_RESET,
	TMD5_H_SEND_ACK,
	TMD5_H_COUNT
};

struct tmd5_hook {
	const char *name;
	unsigned long target;
	void *tramp;
	void *orig_fn;
	u32 orig0;
	int n_copy;
	int patched;
};

static struct tmd5_hook hooks[TMD5_H_COUNT];
static int tmd5_active;
static int allow_patch;
module_param(allow_patch, int, 0644);
MODULE_PARM_DESC(allow_patch, "1 = allow 'enable' to patch the 8 TCP entry points (default 0, inert module)");
static int allow_smp;
module_param(allow_smp, int, 0644);
MODULE_PARM_DESC(allow_smp, "1 = allow text patch on SMP (patch path uses stop_machine; default 0 refuses)");
static DEFINE_MUTEX(tmd5_mutex);

/* resolved kernel helpers (no link-time kernel imports) */
typedef unsigned long (*kallsyms_fn)(const char *);
typedef struct proc_dir_entry *(*proc_create_fn)(const char *, umode_t,
	struct proc_dir_entry *, const struct proc_ops *);
typedef void (*proc_remove_fn)(struct proc_dir_entry *);
typedef long (*srb_fn)(void __user *, size_t, loff_t *, const void *, size_t);
typedef long (*swb_fn)(void *, size_t, loff_t *, const void __user *, size_t);
typedef void *(*module_alloc_fn)(unsigned long);
typedef int (*set_memory_x_fn)(unsigned long, int);
typedef void (*flush_icache_fn)(unsigned long, unsigned long);
typedef int (*patch_text_fn)(void *[], u32[], int);
typedef int (*nf_reg_fn)(struct net *, const struct nf_hook_ops *);
typedef void (*nf_unreg_fn)(struct net *, const struct nf_hook_ops *);
typedef int (*bpf_sock_ops_fn)(struct sock *, struct bpf_sock_ops_kern *, int);
typedef ktime_t (*ktime_get_fn_t)(void);
typedef struct dst_entry *(*route_req_fn_t)(const struct sock *, struct flowi4 *,
					    const struct request_sock *);
typedef struct sk_buff *(*make_synack_fn_t)(const struct sock *,
					    struct dst_entry *,
					    struct request_sock *,
					    struct tcp_fastopen_cookie *,
					    enum tcp_synack_type,
					    struct sk_buff *);
typedef int (*build_send_pkt_fn_t)(struct sk_buff *, const struct sock *,
				   __be32, __be32, struct ip_options_rcu *, u8);
typedef void (*send_unicast_reply_fn_t)(struct sock *, struct sk_buff *,
					const struct ip_options *, __be32, __be32,
					const struct ip_reply_arg *,
					unsigned int, u64);

static kallsyms_fn kln_fn;
static proc_remove_fn k_proc_remove;
static srb_fn k_srb;
static swb_fn k_swb;
static struct proc_dir_entry *tmd5_pde;
static module_alloc_fn k_module_alloc;
static set_memory_x_fn k_set_memory_x;
static flush_icache_fn k_flush_icache;
static patch_text_fn k_patch_text;
static nf_reg_fn k_nf_reg;
static nf_unreg_fn k_nf_unreg;
static bpf_sock_ops_fn k_bpf_sock_ops;
static struct static_key_false *k_cgroup_bpf_key;
static struct static_key_false *k_tcp_tx_delay_key;
static ktime_t (*k_ktime_get)(void);
static void *k_init_net;
static void *k_tracepoint_reset;
static void *k_traceiter_reset;
static route_req_fn_t k_route_req;
static make_synack_fn_t k_make_synack;
static build_send_pkt_fn_t k_build_send_pkt;
static send_unicast_reply_fn_t k_send_reply;

static unsigned long sym_addr(const char *name)
{
	struct kprobe k = { .symbol_name = name };
	unsigned long a = 0;

	if (register_kprobe(&k) == 0) {
		a = (unsigned long)k.addr;
		unregister_kprobe(&k);
	}
	return a;
}

static unsigned long kln(const char *name)
{
	return kln_fn ? kln_fn(name) : sym_addr(name);
}

static bool tmd5_static_key_on(const struct static_key_false *key)
{
	if (!key)
		return false;
	return atomic_read(&key->key.enabled) > 0;
}

/* 5.10 tcp_transmit_time() with the static key read from kallsyms. */
static u64 tmd5_transmit_time(const struct sock *sk)
{
	if (!tmd5_static_key_on(k_tcp_tx_delay_key) || !k_ktime_get)
		return 0;
	{
		u32 delay = (sk->sk_state == TCP_TIME_WAIT) ?
			tcp_twsk(sk)->tw_tx_delay : tcp_sk(sk)->tcp_tx_delay;

		return (u64)k_ktime_get() + (u64)delay * NSEC_PER_USEC;
	}
}

static void tmd5_trace_send_reset(const struct sock *sk,
				  const struct sk_buff *skb)
{
	/* trace_tcp_send_reset(sk, skb): tracepoint static key + CFI-safe
	 * iterator stub, both resolved via kallsyms. */
	struct {
		const char *name;
		struct static_key key;
	} *tp = k_tracepoint_reset;
	void (*iter)(void *, const struct sock *, const struct sk_buff *);

	if (!tp || !k_traceiter_reset)
		return;
	if (atomic_read(&tp->key.enabled) <= 0)
		return;
	iter = (void (*)(void *, const struct sock *, const struct sk_buff *))
		k_traceiter_reset;
	iter(NULL, sk, skb);
}

/* ---- trampoline helpers (aarch64) ---- */

static u32 tmd5_branch(unsigned long dest, unsigned long src)
{
	long off = (long)(dest - src);

	if (off > (128L << 20) || off < -(128L << 20))
		return 0;
	return 0x14000000U | ((u32)(off >> 2) & 0x03FFFFFFU);
}

/* True when the instruction must not be copied out of place. */
static bool tmd5_insn_pc_relative(u32 insn)
{
	u32 op;

	if ((insn & 0x7C000000U) == 0x14000000U)	/* B / BL */
		return true;
	if ((insn & 0xFF000010U) == 0x54000000U)	/* B.cond */
		return true;
	if ((insn & 0x7E000000U) == 0x34000000U)	/* CBZ / CBNZ */
		return true;
	if ((insn & 0x7E000000U) == 0x36000000U)	/* TBZ / TBNZ */
		return true;
	if ((insn & 0x9F000000U) == 0x10000000U ||	/* ADR */
	    (insn & 0x9F000000U) == 0x90000000U)	/* ADRP */
		return true;
	op = (insn >> 24) & 0x3FU;			/* LDR literal forms */
	if (op == 0x18U || op == 0x58U || op == 0x98U || op == 0xD8U ||
	    op == 0x1CU || op == 0x5CU || op == 0x9CU || op == 0xDCU)
		return true;
	return false;
}

static int tmd5_hook_prepare(struct tmd5_hook *h, const char *name)
{
	u32 *tp;
	u32 br_back;
	int i, n = 0;

	if (h->tramp && h->target)
		return 0;
	h->name = name;
	h->target = kln(name);
	if (!h->target)
		return -ENOENT;
	for (i = 0; i < 12; i++) {
		u32 insn = *(volatile u32 *)(h->target + 4 * i);

		if (tmd5_insn_pc_relative(insn))
			break;
		n++;
	}
	if (n < 1)
		return -EILSEQ;
	h->n_copy = n;
	h->orig0 = *(volatile u32 *)h->target;
	if (!h->tramp) {
		if (!k_module_alloc || !k_set_memory_x || !k_flush_icache)
			return -ENOENT;
		h->tramp = k_module_alloc(PAGE_SIZE);
		if (!h->tramp)
			return -ENOMEM;
	}
	tp = (u32 *)h->tramp;
	for (i = 0; i < n; i++)
		tp[i] = *(volatile u32 *)(h->target + 4 * i);
	br_back = tmd5_branch(h->target + 4 * (unsigned long)n,
			      (unsigned long)tp + 4 * (unsigned long)n);
	if (!br_back)
		return -ERANGE;
	tp[n] = br_back;
	k_flush_icache((unsigned long)tp, (unsigned long)tp + 4 * (n + 1));
	k_set_memory_x((unsigned long)tp, 1);
	k_flush_icache((unsigned long)tp, (unsigned long)tp + 4 * (n + 1));
	h->orig_fn = (void *)tp;
	return 0;
}

static int tmd5_hook_patch(struct tmd5_hook *h, void *wrapper)
{
	void *addrs[1];
	u32 insns[1];
	u32 b;

	if (h->patched)
		return 0;
	b = tmd5_branch((unsigned long)wrapper, h->target);
	if (!b)
		return -ERANGE;
	addrs[0] = (void *)h->target;
	insns[0] = b;
	if (k_patch_text(addrs, insns, 1))
		return -EIO;
	h->patched = 1;
	return 0;
}

static int tmd5_hook_unpatch(struct tmd5_hook *h)
{
	void *addrs[1];
	u32 insns[1];

	if (!h->patched)
		return 0;
	addrs[0] = (void *)h->target;
	insns[0] = h->orig0;
	if (k_patch_text(addrs, insns, 1))
		return -EIO;
	h->patched = 0;
	return 0;
}

/* ---------------------------------------------------------------------- */
/* TX digest: compute + write the 16-byte MD5 over an already built       */
/* outgoing skb whose TCP header carries the 16-byte reserved digest field. */
/* ---------------------------------------------------------------------- */

static int tmd5_hash_skb_sa(u8 out[TMD5_DIGEST_SIZE], const struct tmd5_key *key,
			    __be32 saddr, __be32 daddr, const struct sk_buff *skb)
{
	const struct tcphdr *th = tcp_hdr(skb);
	unsigned int hlen = th->doff << 2;
	unsigned int off = (unsigned int)((const u8 *)th - skb->data);
	struct tmd5_ctx ctx;

	if (th->doff < 5 || off + hlen > skb->len)
		return -EINVAL;
	tmd5_init(&ctx);
	tmd5_hash_headers(&ctx, daddr, saddr, th, skb->len);
	if (tmd5_hash_payload(&ctx, skb, off + hlen, skb->len - off - hlen))
		return -EFAULT;
	tmd5_hash_key(&ctx, key);
	tmd5_final(&ctx, out);
	return 0;
}

/* Incoming segment (skb->data points at the TCP header, ip_hdr(skb) valid). */
static int tmd5_hash_skb_rx(u8 out[TMD5_DIGEST_SIZE], const struct tmd5_key *key,
			    const struct sk_buff *skb)
{
	const struct tcphdr *th = tcp_hdr(skb);
	const struct iphdr *iph = ip_hdr(skb);
	unsigned int hlen = th->doff << 2;
	unsigned int off = (unsigned int)((const u8 *)th - skb->data);
	unsigned int tcp_len = skb->len - off;
	struct tmd5_ctx ctx;

	if (th->doff < 5 || hlen > tcp_len)
		return -EINVAL;
	tmd5_init(&ctx);
	tmd5_hash_headers(&ctx, iph->daddr, iph->saddr, th, tcp_len);
	if (tmd5_hash_payload(&ctx, skb, off + hlen, tcp_len - hlen))
		return -EFAULT;
	tmd5_hash_key(&ctx, key);
	tmd5_final(&ctx, out);
	return 0;
}

static void tmd5_digest_tx(struct sk_buff *skb, __be32 saddr, __be32 daddr)
{
	struct tcphdr *th = tcp_hdr(skb);
	const u8 *md5_loc = NULL;
	struct tmd5_key key;
	u8 newhash[TMD5_DIGEST_SIZE];

	if (th->doff < 5)
		return;
	if (tmd5_parse_options(th, &md5_loc))
		return;
	if (!md5_loc)
		return;
	if (!tmd5_key_lookup(saddr, ntohs(th->source), daddr, &key)) {
		atomic_long_inc(&c_digest_lookup_miss);
		return;
	}
	if ((u8 *)md5_loc + TMD5_DIGEST_SIZE > skb_tail_pointer(skb)) {
		atomic_long_inc(&c_tx_fail);
		return;
	}
	if (tmd5_hash_skb_sa(newhash, &key, saddr, daddr, skb)) {
		atomic_long_inc(&c_tx_fail);
		return;
	}
	memcpy((u8 *)md5_loc, newhash, TMD5_DIGEST_SIZE);
	atomic_long_inc(&c_tx_signed);
}

/* ---------------------------------------------------------------------- */
/* 5.10 tcp_out_options replica (vendor net/ipv4/tcp_output.c layout)      */
/* ---------------------------------------------------------------------- */

#define TM_OPTION_SACK_ADVERTISE	(1 << 0)
#define TM_OPTION_TS			(1 << 1)
#define TM_OPTION_MD5			(1 << 2)
#define TM_OPTION_WSCALE		(1 << 3)
#define TM_OPTION_FAST_OPEN_COOKIE	(1 << 8)

struct tcp_out_options {
	u16 options;
	u16 mss;
	u8 ws;
	u8 num_sack_blocks;
	u8 hash_size;
	u8 bpf_opt_len;
	u8 *hash_location;
	__u32 tsval, tsecr;
	struct tcp_fastopen_cookie *fastopen_cookie;
	struct mptcp_out_options mptcp;
};

/* ---------------------------------------------------------------------- */
/* Ported 7.4 option builders (5.10 signatures, vendor struct layout)     */
/* ---------------------------------------------------------------------- */

static __u16 tmd5_advertise_mss(struct sock *sk)
{
	struct tcp_sock *tp = tcp_sk(sk);
	const struct dst_entry *dst = __sk_dst_get(sk);
	int mss = tp->advmss;

	if (dst) {
		unsigned int metric = dst_metric_advmss(dst);

		if (metric < mss) {
			mss = metric;
			tp->advmss = mss;
		}
	}
	return (__u16)mss;
}

/* 7.4 tcp_established_options(): MD5 option first, TS, MPTCP (not set in
 * this kernel), SACK blocks in the remaining option space. */
static unsigned int tmd5_established_options(struct sock *sk,
					     struct sk_buff *skb,
					     struct tcp_out_options *opts,
					     struct tcp_md5sig_key **md5)
{
	struct tcp_sock *tp = tcp_sk(sk);
	unsigned int size = 0;
	unsigned int eff_sacks;
	struct tmd5_key key;

	opts->options = 0;
	*md5 = NULL;

	if (tmd5_key_for_sk(sk, &key)) {
		opts->options |= TM_OPTION_MD5;
		size += TCPOLEN_MD5SIG_ALIGNED;
		/* 7.4 __tcp_transmit_skb md5 block: no GSO for signed sockets */
		sk_nocaps_add(sk, NETIF_F_GSO_MASK);
	}

	if (likely(tp->rx_opt.tstamp_ok)) {
		opts->options |= TM_OPTION_TS;
		opts->tsval = skb ? tcp_skb_timestamp(skb) + tp->tsoffset : 0;
		opts->tsecr = tp->rx_opt.ts_recent;
		size += TCPOLEN_TSTAMP_ALIGNED;
	}

	eff_sacks = tp->rx_opt.num_sacks + tp->rx_opt.dsack;
	if (unlikely(eff_sacks)) {
		const unsigned int remaining = MAX_TCP_OPTION_SPACE - size;

		if (unlikely(remaining < TCPOLEN_SACK_BASE_ALIGNED +
					       TCPOLEN_SACK_PERBLOCK))
			return size;

		opts->num_sack_blocks =
			min_t(unsigned int, eff_sacks,
			      (remaining - TCPOLEN_SACK_BASE_ALIGNED) /
			      TCPOLEN_SACK_PERBLOCK);

		size += TCPOLEN_SACK_BASE_ALIGNED +
			opts->num_sack_blocks * TCPOLEN_SACK_PERBLOCK;
	}

	return size;
}

/* 7.4 tcp_syn_options(): MD5 disables timestamps and reserves 20 bytes. */
static unsigned int tmd5_syn_options(struct sock *sk, struct sk_buff *skb,
				     struct tcp_out_options *opts,
				     struct tcp_md5sig_key **md5)
{
	struct tcp_sock *tp = tcp_sk(sk);
	unsigned int remaining = MAX_TCP_OPTION_SPACE;
	struct tcp_fastopen_request *fastopen = tp->fastopen_req;
	bool timestamps;
	struct tmd5_key key;

	opts->options = 0;
	*md5 = NULL;

	if (tmd5_key_for_sk(sk, &key)) {
		timestamps = false;
		opts->options |= TM_OPTION_MD5;
		remaining -= TCPOLEN_MD5SIG_ALIGNED;
		sk_nocaps_add(sk, NETIF_F_GSO_MASK);
	} else {
		timestamps = READ_ONCE(sock_net(sk)->ipv4.sysctl_tcp_timestamps);
	}

	/* We always get an MSS option. */
	opts->mss = tmd5_advertise_mss(sk);
	remaining -= TCPOLEN_MSS_ALIGNED;

	if (likely(timestamps)) {
		opts->options |= TM_OPTION_TS;
		opts->tsval = tcp_skb_timestamp(skb) + tp->tsoffset;
		opts->tsecr = tp->rx_opt.ts_recent;
		remaining -= TCPOLEN_TSTAMP_ALIGNED;
	}
	if (likely(READ_ONCE(sock_net(sk)->ipv4.sysctl_tcp_window_scaling))) {
		opts->ws = tp->rx_opt.rcv_wscale;
		opts->options |= TM_OPTION_WSCALE;
		remaining -= TCPOLEN_WSCALE_ALIGNED;
	}
	if (likely(READ_ONCE(sock_net(sk)->ipv4.sysctl_tcp_sack))) {
		opts->options |= TM_OPTION_SACK_ADVERTISE;
		if (unlikely(!(TM_OPTION_TS & opts->options)))
			remaining -= TCPOLEN_SACKPERM_ALIGNED;
	}

	if (fastopen && fastopen->cookie.len >= 0) {
		u32 need = fastopen->cookie.len;

		need += fastopen->cookie.exp ? TCPOLEN_EXP_FASTOPEN_BASE :
					       TCPOLEN_FASTOPEN_BASE;
		need = (need + 3) & ~3U;	/* Align to 32 bits */
		if (remaining >= need) {
			opts->options |= TM_OPTION_FAST_OPEN_COOKIE;
			opts->fastopen_cookie = &fastopen->cookie;
			remaining -= need;
			tp->syn_fastopen = 1;
			tp->syn_fastopen_exp = fastopen->cookie.exp ? 1 : 0;
		}
	}

	/* CONFIG_SMC / CONFIG_MPTCP are not set on the reference kernel: the
	 * kernel's smc_set_option() and mptcp_syn_options() blocks are
	 * compile-time no-ops. */
	return MAX_TCP_OPTION_SPACE - remaining;
}

/* 7.4 tcp_synack_options(): MD5 key looked up by the request tuple; with
 * MD5 present the kernel's rule ireq->tstamp_ok &= !ireq->sack_ok applies
 * (except for SYN cookies). */
static unsigned int tmd5_synack_options(const struct sock *sk,
					struct request_sock *req,
					unsigned int mss, struct sk_buff *skb,
					struct tcp_out_options *opts,
					const struct tcp_md5sig_key *md5,
					struct tcp_fastopen_cookie *foc,
					enum tcp_synack_type synack_type,
					struct sk_buff *syn_skb)
{
	struct inet_request_sock *ireq = inet_rsk(req);
	unsigned int remaining = MAX_TCP_OPTION_SPACE;
	struct tmd5_key key;

	(void)md5;
	(void)syn_skb;

	if (tmd5_key_for_rsk(req, &key)) {
		opts->options |= TM_OPTION_MD5;
		remaining -= TCPOLEN_MD5SIG_ALIGNED;

		/* We can't fit any SACK blocks in a packet with MD5 + TS. */
		if (synack_type != TCP_SYNACK_COOKIE)
			ireq->tstamp_ok &= !ireq->sack_ok;
	}

	/* We always send an MSS option. */
	opts->mss = mss;
	remaining -= TCPOLEN_MSS_ALIGNED;

	if (likely(ireq->wscale_ok)) {
		opts->ws = ireq->rcv_wscale;
		opts->options |= TM_OPTION_WSCALE;
		remaining -= TCPOLEN_WSCALE_ALIGNED;
	}
	if (likely(ireq->tstamp_ok)) {
		opts->options |= TM_OPTION_TS;
		opts->tsval = tcp_skb_timestamp(skb) + tcp_rsk(req)->ts_off;
		opts->tsecr = READ_ONCE(req->ts_recent);
		remaining -= TCPOLEN_TSTAMP_ALIGNED;
	}
	if (likely(ireq->sack_ok)) {
		opts->options |= TM_OPTION_SACK_ADVERTISE;
		if (unlikely(!ireq->tstamp_ok))
			remaining -= TCPOLEN_SACKPERM_ALIGNED;
	}
	if (foc != NULL && foc->len >= 0) {
		u32 need = foc->len;

		need += foc->exp ? TCPOLEN_EXP_FASTOPEN_BASE :
				   TCPOLEN_FASTOPEN_BASE;
		need = (need + 3) & ~3U;	/* Align to 32 bits */
		if (remaining >= need) {
			opts->options |= TM_OPTION_FAST_OPEN_COOKIE;
			opts->fastopen_cookie = foc;
			remaining -= need;
		}
	}

	return MAX_TCP_OPTION_SPACE - remaining;
}

/* 7.4 tcp_options_write() with the 5.10 pointer signature. */
static void tmd5_options_write(__be32 *ptr, struct tcp_sock *tp,
			       struct tcp_out_options *opts)
{
	u16 options = opts->options;	/* mungable copy */

	if (unlikely(TM_OPTION_MD5 & options)) {
		*ptr++ = htonl((TCPOPT_NOP << 24) | (TCPOPT_NOP << 16) |
			       (TCPOPT_MD5SIG << 8) | TCPOLEN_MD5SIG);
		/* overload cookie hash location */
		opts->hash_location = (__u8 *)ptr;
		ptr += 4;
	}

	if (unlikely(opts->mss)) {
		*ptr++ = htonl((TCPOPT_MSS << 24) |
			       (TCPOLEN_MSS << 16) |
			       opts->mss);
	}

	if (likely(TM_OPTION_TS & options)) {
		if (unlikely(TM_OPTION_SACK_ADVERTISE & options)) {
			*ptr++ = htonl((TCPOPT_SACK_PERM << 24) |
				       (TCPOLEN_SACK_PERM << 16) |
				       (TCPOPT_TIMESTAMP << 8) |
				       TCPOLEN_TIMESTAMP);
			options &= ~TM_OPTION_SACK_ADVERTISE;
		} else {
			*ptr++ = htonl((TCPOPT_NOP << 24) |
				       (TCPOPT_NOP << 16) |
				       (TCPOPT_TIMESTAMP << 8) |
				       TCPOLEN_TIMESTAMP);
		}
		*ptr++ = htonl(opts->tsval);
		*ptr++ = htonl(opts->tsecr);
	}

	if (unlikely(TM_OPTION_SACK_ADVERTISE & options)) {
		*ptr++ = htonl((TCPOPT_NOP << 24) |
			       (TCPOPT_NOP << 16) |
			       (TCPOPT_SACK_PERM << 8) |
			       TCPOLEN_SACK_PERM);
	}

	if (unlikely(TM_OPTION_WSCALE & options)) {
		*ptr++ = htonl((TCPOPT_NOP << 24) |
			       (TCPOPT_WINDOW << 16) |
			       (TCPOLEN_WINDOW << 8) |
			       opts->ws);
	}

	if (unlikely(opts->num_sack_blocks)) {
		struct tcp_sack_block *sp = tp->rx_opt.dsack ?
			tp->duplicate_sack : tp->selective_acks;
		int this_sack;

		*ptr++ = htonl((TCPOPT_NOP  << 24) |
			       (TCPOPT_NOP  << 16) |
			       (TCPOPT_SACK <<  8) |
			       (TCPOLEN_SACK_BASE + (opts->num_sack_blocks *
						     TCPOLEN_SACK_PERBLOCK)));

		for (this_sack = 0; this_sack < opts->num_sack_blocks;
		     ++this_sack) {
			*ptr++ = htonl(sp[this_sack].start_seq);
			*ptr++ = htonl(sp[this_sack].end_seq);
		}

		tp->rx_opt.dsack = 0;
	}

	if (unlikely(TM_OPTION_FAST_OPEN_COOKIE & options)) {
		struct tcp_fastopen_cookie *foc = opts->fastopen_cookie;
		u8 *p = (u8 *)ptr;
		u32 len; /* Fast Open option length */

		if (foc->exp) {
			len = TCPOLEN_EXP_FASTOPEN_BASE + foc->len;
			*ptr = htonl((TCPOPT_EXP << 24) | (len << 16) |
				     TCPOPT_FASTOPEN_MAGIC);
			p += TCPOLEN_EXP_FASTOPEN_BASE;
		} else {
			len = TCPOLEN_FASTOPEN_BASE + foc->len;
			*p++ = TCPOPT_FASTOPEN;
			*p++ = len;
		}

		memcpy(p, foc->val, foc->len);
		if ((len & 3) == 2) {
			p[foc->len] = TCPOPT_NOP;
			p[foc->len + 1] = TCPOPT_NOP;
		}
		ptr += (len + 3) >> 2;
	}

	/* CONFIG_SMC / CONFIG_MPTCP are not set: smc_options_write() and
	 * mptcp_options_write() are compile-time no-ops in the kernel. */
}

/* ---------------------------------------------------------------------- */
/* Ported tcp_v4_send_synack: signs the SYN-ACK before the partial         */
/* checksum, then sends it through ip_build_and_send_pkt().               */
/* ---------------------------------------------------------------------- */

static struct sock *tmd5_sk_to_full_sk(struct sock *sk)
{
	if (sk && sk->sk_state == TCP_NEW_SYN_RECV)
		sk = inet_reqsk(sk)->rsk_listener;
	return sk;
}

/* 5.10 tcp_call_bpf(..., BPF_SOCK_OPS_NEEDS_ECN) + BPF_CGROUP_RUN_PROG_SOCK_OPS
 * replicated with kallsyms-resolved cgroup-BPF symbols (the header inline
 * references non-exported symbols). */
static bool tmd5_bpf_ca_needs_ecn(struct sock *sk)
{
	struct bpf_sock_ops_kern sock_ops;
	struct sock *full;
	int ret;

	if (!k_bpf_sock_ops || !tmd5_static_key_on(k_cgroup_bpf_key))
		return false;
	memset(&sock_ops, 0, offsetof(struct bpf_sock_ops_kern, temp));
	if (sk_fullsock(sk)) {
		sock_ops.is_fullsock = 1;
		sock_owned_by_me(sk);
	}
	sock_ops.sk = sk;
	sock_ops.op = BPF_SOCK_OPS_NEEDS_ECN;
	full = tmd5_sk_to_full_sk(sk);
	if (!full || !sk_fullsock(full))
		return false;
	ret = k_bpf_sock_ops(full, &sock_ops, BPF_CGROUP_SOCK_OPS);
	if (ret == 0)
		ret = sock_ops.reply;
	else
		ret = -1;
	return ret == 1;
}

static int tmd5_send_synack(const struct sock *sk, struct dst_entry *dst,
			    struct flowi *fl, struct request_sock *req,
			    struct tcp_fastopen_cookie *foc,
			    enum tcp_synack_type synack_type,
			    struct sk_buff *syn_skb)
{
	const struct inet_request_sock *ireq = inet_rsk(req);
	struct flowi4 fl4;
	int err = -1;
	struct sk_buff *skb;
	u8 tos;

	/* First, grab a route. */
	if (!dst && (dst = k_route_req(sk, &fl4, req)) == NULL)
		return -1;

	skb = k_make_synack(sk, dst, req, foc, synack_type, syn_skb);

	if (skb) {
		struct tcphdr *th = tcp_hdr(skb);

		/* 7.4 signs the SYN-ACK before the checksum is taken; the
		 * 5.10 __tcp_v4_send_check() body is inlined here because it
		 * only installs the partial checksum. */
		tmd5_digest_tx(skb, ireq->ir_loc_addr, ireq->ir_rmt_addr);

		th->check = ~tcp_v4_check(skb->len, ireq->ir_loc_addr,
					  ireq->ir_rmt_addr, 0);
		skb->csum_start = (unsigned char *)skb_transport_header(skb) -
				  skb->head;
		skb->csum_offset = offsetof(struct tcphdr, check);

		tos = READ_ONCE(sock_net(sk)->ipv4.sysctl_tcp_reflect_tos) ?
				(tcp_rsk(req)->syn_tos & ~INET_ECN_MASK) |
				(inet_sk(sk)->tos & INET_ECN_MASK) :
				inet_sk(sk)->tos;

		if (!INET_ECN_is_capable(tos) &&
		    tmd5_bpf_ca_needs_ecn((struct sock *)req))
			tos |= INET_ECN_ECT_0;

		rcu_read_lock();
		err = k_build_send_pkt(skb, sk, ireq->ir_loc_addr,
				       ireq->ir_rmt_addr,
				       rcu_dereference(ireq->ireq_opt),
				       tos);
		rcu_read_unlock();
		err = net_xmit_eval(err);
	}

	return err;
}

/* ---------------------------------------------------------------------- */
/* Ported tcp_v4_send_reset: verifies the incoming MD5 when the key is     */
/* only reachable through the table and signs the reset reply.            */
/* ---------------------------------------------------------------------- */

static void tmd5_send_reset(const struct sock *sk, struct sk_buff *skb)
{
	const struct tcphdr *th = tcp_hdr(skb);
	struct {
		struct tcphdr th;
		__be32 opt[(TCPOLEN_MD5SIG_ALIGNED >> 2)];
	} rep;
	struct ip_reply_arg arg;
	struct tmd5_key key;
	const u8 *hash_location = NULL;
	u64 transmit_time = 0;
	struct sock *ctl_sk;
	struct net *net;
	int has_key = 0;

	/* Never send a reset in response to a reset. */
	if (th->rst)
		return;

	/* If sk not NULL, it means we did a successful lookup and incoming
	 * route had to be correct. prequeue might have dropped our dst. */
	if (!sk && skb_rtable(skb)->rt_type != RTN_LOCAL)
		return;

	/* Swap the send and the receive. */
	memset(&rep, 0, sizeof(rep));
	rep.th.dest   = th->source;
	rep.th.source = th->dest;
	rep.th.doff   = sizeof(struct tcphdr) / 4;
	rep.th.rst    = 1;

	if (th->ack) {
		rep.th.seq = th->ack_seq;
	} else {
		rep.th.ack = 1;
		rep.th.ack_seq = htonl(ntohl(th->seq) + th->syn + th->fin +
				       skb->len - (th->doff << 2));
	}

	memset(&arg, 0, sizeof(arg));
	arg.iov[0].iov_base = (unsigned char *)&rep;
	arg.iov[0].iov_len  = sizeof(rep.th);

	net = sk ? sock_net(sk) : dev_net(skb_dst(skb)->dev);

	/* 7.4 md5 block: with a full socket the key comes from the socket
	 * tuple; otherwise (no socket) the incoming hash must verify against
	 * a listener-side key before any reset is sent. Either way a
	 * matching key signs the reply. */
	rcu_read_lock();
	if (tmd5_parse_options(th, &hash_location))
		hash_location = NULL;
	if (sk && sk_fullsock(sk)) {
		has_key = tmd5_key_lookup(ip_hdr(skb)->daddr, ntohs(th->dest),
					  ip_hdr(skb)->saddr, &key);
	} else if (hash_location) {
		u8 newhash[TMD5_DIGEST_SIZE];

		has_key = tmd5_key_lookup(ip_hdr(skb)->daddr,
					  ntohs(th->dest),
					  ip_hdr(skb)->saddr, &key);
		if (!has_key) {
			/* don't send rst if it can't find key */
			rcu_read_unlock();
			return;
		}
		if (tmd5_hash_skb_rx(newhash, &key, skb) ||
		    tmd5_memneq(hash_location, newhash, TMD5_DIGEST_SIZE)) {
			rcu_read_unlock();
			return;
		}
	}
	if (has_key) {
		rep.opt[0] = htonl((TCPOPT_NOP << 24) |
				   (TCPOPT_NOP << 16) |
				   (TCPOPT_MD5SIG << 8) |
				   TCPOLEN_MD5SIG);
		/* Update length and the length the header thinks exists */
		arg.iov[0].iov_len += TCPOLEN_MD5SIG_ALIGNED;
		rep.th.doff = arg.iov[0].iov_len / 4;

		tmd5_hash_hdr((u8 *)&rep.opt[1], &key,
			      ip_hdr(skb)->saddr, ip_hdr(skb)->daddr, &rep.th);
		atomic_long_inc(&c_rst_signed);
	}

	arg.csum = csum_tcpudp_nofold(ip_hdr(skb)->daddr,
				      ip_hdr(skb)->saddr, /* XXX */
				      arg.iov[0].iov_len, IPPROTO_TCP, 0);
	arg.csumoffset = offsetof(struct tcphdr, check) / 2;
	arg.flags = (sk && inet_sk_transparent(sk)) ?
		    IP_REPLY_ARG_NOSRCCHECK : 0;

	if (sk) {
		arg.bound_dev_if = sk->sk_bound_dev_if;
		if (sk_fullsock(sk))
			tmd5_trace_send_reset(sk, skb);
	}

	BUILD_BUG_ON(offsetof(struct sock, sk_bound_dev_if) !=
		     offsetof(struct inet_timewait_sock, tw_bound_dev_if));

	arg.tos = ip_hdr(skb)->tos;
	arg.uid = sock_net_uid(net, sk && sk_fullsock(sk) ? sk : NULL);
	local_bh_disable();
	ctl_sk = this_cpu_read(*net->ipv4.tcp_sk);
	if (sk) {
		ctl_sk->sk_mark = (sk->sk_state == TCP_TIME_WAIT) ?
				   inet_twsk(sk)->tw_mark : sk->sk_mark;
		ctl_sk->sk_priority = (sk->sk_state == TCP_TIME_WAIT) ?
				   inet_twsk(sk)->tw_priority : sk->sk_priority;
		transmit_time = tmd5_transmit_time(sk);
	}
	k_send_reply(ctl_sk,
			      skb, &TCP_SKB_CB(skb)->header.h4.opt,
			      ip_hdr(skb)->saddr, ip_hdr(skb)->daddr,
			      &arg, arg.iov[0].iov_len,
			      transmit_time);

	ctl_sk->sk_mark = 0;
	__TCP_INC_STATS(net, TCP_MIB_OUTSEGS);
	__TCP_INC_STATS(net, TCP_MIB_OUTRSTS);
	local_bh_enable();
	rcu_read_unlock();
}

/* ---------------------------------------------------------------------- */
/* Ported tcp_v4_send_ack: 7.4 md5 block signs the reply when a key        */
/* matches the incoming segment tuple.                                     */
/* ---------------------------------------------------------------------- */

static void tmd5_send_ack(const struct sock *sk,
			  struct sk_buff *skb, u32 seq, u32 ack,
			  u32 win, u32 tsval, u32 tsecr, int oif,
			  struct tcp_md5sig_key *key,
			  int reply_flags, u8 tos)
{
	const struct tcphdr *th = tcp_hdr(skb);
	struct {
		struct tcphdr th;
		__be32 opt[(TCPOLEN_TSTAMP_ALIGNED >> 2) +
			   (TCPOLEN_MD5SIG_ALIGNED >> 2)];
	} rep;
	struct net *net = sock_net(sk);
	struct ip_reply_arg arg;
	struct sock *ctl_sk;
	struct tmd5_key mkey;
	u64 transmit_time;

	(void)key;

	memset(&rep.th, 0, sizeof(struct tcphdr));
	memset(&arg, 0, sizeof(arg));

	arg.iov[0].iov_base = (unsigned char *)&rep;
	arg.iov[0].iov_len  = sizeof(rep.th);
	if (tsecr) {
		rep.opt[0] = htonl((TCPOPT_NOP << 24) | (TCPOPT_NOP << 16) |
				   (TCPOPT_TIMESTAMP << 8) |
				   TCPOLEN_TIMESTAMP);
		rep.opt[1] = htonl(tsval);
		rep.opt[2] = htonl(tsecr);
		arg.iov[0].iov_len += TCPOLEN_TSTAMP_ALIGNED;
	}

	/* Swap the send and the receive. */
	rep.th.dest    = th->source;
	rep.th.source  = th->dest;
	rep.th.doff    = arg.iov[0].iov_len / 4;
	rep.th.seq     = htonl(seq);
	rep.th.ack_seq = htonl(ack);
	rep.th.ack     = 1;
	rep.th.window  = htons(win);

	if (tmd5_key_lookup(ip_hdr(skb)->daddr, ntohs(th->dest),
			    ip_hdr(skb)->saddr, &mkey)) {
		int offset = (tsecr) ? 3 : 0;

		rep.opt[offset++] = htonl((TCPOPT_NOP << 24) |
					  (TCPOPT_NOP << 16) |
					  (TCPOPT_MD5SIG << 8) |
					  TCPOLEN_MD5SIG);
		arg.iov[0].iov_len += TCPOLEN_MD5SIG_ALIGNED;
		rep.th.doff = arg.iov[0].iov_len / 4;

		tmd5_hash_hdr((u8 *)&rep.opt[offset], &mkey,
			      ip_hdr(skb)->saddr, ip_hdr(skb)->daddr, &rep.th);
		atomic_long_inc(&c_ack_signed);
	}

	arg.flags = reply_flags;
	arg.csum = csum_tcpudp_nofold(ip_hdr(skb)->daddr,
				      ip_hdr(skb)->saddr, /* XXX */
				      arg.iov[0].iov_len, IPPROTO_TCP, 0);
	arg.csumoffset = offsetof(struct tcphdr, check) / 2;
	if (oif)
		arg.bound_dev_if = oif;
	arg.tos = tos;
	arg.uid = sock_net_uid(net, sk_fullsock(sk) ? sk : NULL);
	local_bh_disable();
	ctl_sk = this_cpu_read(*net->ipv4.tcp_sk);
	ctl_sk->sk_mark = (sk->sk_state == TCP_TIME_WAIT) ?
			   inet_twsk(sk)->tw_mark : sk->sk_mark;
	ctl_sk->sk_priority = (sk->sk_state == TCP_TIME_WAIT) ?
			   inet_twsk(sk)->tw_priority : sk->sk_priority;
	transmit_time = tmd5_transmit_time(sk);
	k_send_reply(ctl_sk,
			      skb, &TCP_SKB_CB(skb)->header.h4.opt,
			      ip_hdr(skb)->saddr, ip_hdr(skb)->daddr,
			      &arg, arg.iov[0].iov_len,
			      transmit_time);

	ctl_sk->sk_mark = 0;
	__TCP_INC_STATS(net, TCP_MIB_OUTSEGS);
	local_bh_enable();
}

/* ---------------------------------------------------------------------- */
/* Wrappers installed in the patched prologues                            */
/* ---------------------------------------------------------------------- */

typedef unsigned int (*est_opts_fn)(struct sock *, struct sk_buff *,
				    struct tcp_out_options *,
				    struct tcp_md5sig_key **);
typedef unsigned int (*syn_opts_fn)(struct sock *, struct sk_buff *,
				    struct tcp_out_options *,
				    struct tcp_md5sig_key **);
typedef unsigned int (*synack_opts_fn)(const struct sock *,
				       struct request_sock *, unsigned int,
				       struct sk_buff *,
				       struct tcp_out_options *,
				       const struct tcp_md5sig_key *,
				       struct tcp_fastopen_cookie *,
				       enum tcp_synack_type,
				       struct sk_buff *);
typedef void (*opts_write_fn)(__be32 *, struct tcp_sock *,
			      struct tcp_out_options *);
typedef void (*send_check_fn)(struct sock *, struct sk_buff *);
typedef int (*send_synack_fn)(const struct sock *, struct dst_entry *,
			      struct flowi *, struct request_sock *,
			      struct tcp_fastopen_cookie *,
			      enum tcp_synack_type, struct sk_buff *);
typedef void (*send_reset_fn)(const struct sock *, struct sk_buff *);
typedef void (*send_ack_fn)(const struct sock *, struct sk_buff *, u32, u32,
			    u32, u32, u32, int, struct tcp_md5sig_key *, int, u8);

static bool tmd5_bpf_hdr_opt_flag(const struct tcp_sock *tp)
{
	return BPF_SOCK_OPS_TEST_FLAG(tp, BPF_SOCK_OPS_WRITE_HDR_OPT_CB_FLAG);
}

static unsigned int tmd5_wrap_established_options(struct sock *sk,
						  struct sk_buff *skb,
						  struct tcp_out_options *opts,
						  struct tcp_md5sig_key **md5)
{
	est_opts_fn orig = (est_opts_fn)hooks[TMD5_H_EST].orig_fn;
	struct tmd5_key k;

	if (!READ_ONCE(tmd5_active))
		return orig(sk, skb, opts, md5);
	if (tmd5_bpf_hdr_opt_flag(tcp_sk(sk))) {
		if (!tmd5_key_for_sk(sk, &k)) {
			atomic_long_inc(&c_bpf_delegated);
			return orig(sk, skb, opts, md5);
		}
		atomic_long_inc(&c_bpf_conflict);
	}
	return tmd5_established_options(sk, skb, opts, md5);
}

static unsigned int tmd5_wrap_syn_options(struct sock *sk,
					  struct sk_buff *skb,
					  struct tcp_out_options *opts,
					  struct tcp_md5sig_key **md5)
{
	syn_opts_fn orig = (syn_opts_fn)hooks[TMD5_H_SYN].orig_fn;
	struct tmd5_key k;

	if (!READ_ONCE(tmd5_active))
		return orig(sk, skb, opts, md5);
	if (tmd5_bpf_hdr_opt_flag(tcp_sk(sk))) {
		if (!tmd5_key_for_sk(sk, &k)) {
			atomic_long_inc(&c_bpf_delegated);
			return orig(sk, skb, opts, md5);
		}
		atomic_long_inc(&c_bpf_conflict);
	}
	return tmd5_syn_options(sk, skb, opts, md5);
}

static unsigned int tmd5_wrap_synack_options(const struct sock *sk,
					     struct request_sock *req,
					     unsigned int mss,
					     struct sk_buff *skb,
					     struct tcp_out_options *opts,
					     const struct tcp_md5sig_key *md5,
					     struct tcp_fastopen_cookie *foc,
					     enum tcp_synack_type synack_type,
					     struct sk_buff *syn_skb)
{
	synack_opts_fn orig = (synack_opts_fn)hooks[TMD5_H_SYNACK].orig_fn;
	struct tmd5_key k;

	if (!READ_ONCE(tmd5_active))
		return orig(sk, req, mss, skb, opts, md5, foc, synack_type,
			    syn_skb);
	if (tmd5_bpf_hdr_opt_flag(tcp_sk(sk))) {
		if (!tmd5_key_for_rsk(req, &k)) {
			atomic_long_inc(&c_bpf_delegated);
			return orig(sk, req, mss, skb, opts, md5, foc,
				    synack_type, syn_skb);
		}
		atomic_long_inc(&c_bpf_conflict);
	}
	return tmd5_synack_options(sk, req, mss, skb, opts, md5, foc,
				   synack_type, syn_skb);
}

static void tmd5_wrap_options_write(__be32 *ptr, struct tcp_sock *tp,
				    struct tcp_out_options *opts)
{
	opts_write_fn orig = (opts_write_fn)hooks[TMD5_H_OPTS_WRITE].orig_fn;

	if (!READ_ONCE(tmd5_active)) {
		orig(ptr, tp, opts);
		return;
	}
	tmd5_options_write(ptr, tp, opts);
}

static void tmd5_wrap_send_check(struct sock *sk, struct sk_buff *skb)
{
	send_check_fn orig = (send_check_fn)hooks[TMD5_H_SEND_CHECK].orig_fn;

	if (READ_ONCE(tmd5_active)) {
		const struct inet_sock *inet = inet_sk(sk);

		tmd5_digest_tx(skb, inet->inet_saddr, inet->inet_daddr);
	}
	orig(sk, skb);
}

static int tmd5_wrap_send_synack(const struct sock *sk, struct dst_entry *dst,
				 struct flowi *fl, struct request_sock *req,
				 struct tcp_fastopen_cookie *foc,
				 enum tcp_synack_type synack_type,
				 struct sk_buff *syn_skb)
{
	send_synack_fn orig = (send_synack_fn)hooks[TMD5_H_SEND_SYNACK].orig_fn;

	if (!READ_ONCE(tmd5_active))
		return orig(sk, dst, fl, req, foc, synack_type, syn_skb);
	return tmd5_send_synack(sk, dst, fl, req, foc, synack_type, syn_skb);
}

static void tmd5_wrap_send_reset(const struct sock *sk, struct sk_buff *skb)
{
	send_reset_fn orig = (send_reset_fn)hooks[TMD5_H_SEND_RESET].orig_fn;

	if (!READ_ONCE(tmd5_active)) {
		orig(sk, skb);
		return;
	}
	tmd5_send_reset(sk, skb);
}

static void tmd5_wrap_send_ack(const struct sock *sk, struct sk_buff *skb,
			       u32 seq, u32 ack, u32 win, u32 tsval, u32 tsecr,
			       int oif, struct tcp_md5sig_key *key,
			       int reply_flags, u8 tos)
{
	send_ack_fn orig = (send_ack_fn)hooks[TMD5_H_SEND_ACK].orig_fn;

	if (!READ_ONCE(tmd5_active)) {
		orig(sk, skb, seq, ack, win, tsval, tsecr, oif, key,
		     reply_flags, tos);
		return;
	}
	tmd5_send_ack(sk, skb, seq, ack, win, tsval, tsecr, oif, key,
		      reply_flags, tos);
}

static const char *const tmd5_hook_names[TMD5_H_COUNT] = {
	"tcp_established_options",
	"tcp_syn_options",
	"tcp_synack_options",
	"tcp_options_write",
	"tcp_v4_send_check",
	"tcp_v4_send_synack",
	"tcp_v4_send_reset",
	"tcp_v4_send_ack",
};

static void *const tmd5_hook_wrappers[TMD5_H_COUNT] = {
	(void *)tmd5_wrap_established_options,
	(void *)tmd5_wrap_syn_options,
	(void *)tmd5_wrap_synack_options,
	(void *)tmd5_wrap_options_write,
	(void *)tmd5_wrap_send_check,
	(void *)tmd5_wrap_send_synack,
	(void *)tmd5_wrap_send_reset,
	(void *)tmd5_wrap_send_ack,
};

/* ---------------------------------------------------------------------- */
/* RX verify hook (netfilter NF_INET_LOCAL_IN) — 7.4 tcp_inbound_hash()    */
/* ---------------------------------------------------------------------- */

static struct nf_hook_ops tmd5_nf_ops = {
	.hook = NULL, /* set in tmd5_enable to tmd5_nf_hook (below) */
	.pf = NFPROTO_IPV4,
	.hooknum = NF_INET_LOCAL_IN,
	.priority = NF_IP_PRI_FIRST,
};

static unsigned int tmd5_nf_hook(void *priv, struct sk_buff *skb,
				 const struct nf_hook_state *state)
{
	struct iphdr _iph, *iph;
	struct tcphdr _th, *th;
	u8 hdrbuf[60];
	unsigned int ipoff, thoff, optlen, tcp_len;
	const u8 *md5_loc = NULL;
	struct tmd5_key key;
	int has_key, rc;

	(void)priv;
	(void)state;

	ipoff = (unsigned int)(skb_network_header(skb) - skb->data);
	iph = skb_header_pointer(skb, ipoff, sizeof(_iph), &_iph);
	if (!iph || iph->protocol != IPPROTO_TCP)
		return NF_ACCEPT;
	if (iph->ihl < 5 || ntohs(iph->tot_len) < iph->ihl * 4 + sizeof(struct tcphdr))
		return NF_ACCEPT;
	thoff = ipoff + iph->ihl * 4;
	th = skb_header_pointer(skb, thoff, sizeof(_th), &_th);
	if (!th)
		return NF_ACCEPT;
	optlen = th->doff * 4;
	if (optlen < sizeof(struct tcphdr) || optlen > 60)
		return NF_ACCEPT;
	if (optlen > sizeof(struct tcphdr)) {
		if (skb_copy_bits(skb, (int)thoff, hdrbuf, (int)optlen))
			return NF_ACCEPT;
		th = (struct tcphdr *)hdrbuf;
	}

	rc = tmd5_parse_options(th, &md5_loc);
	if (rc) {
		atomic_long_inc(&c_rx_badhdr);
		return NF_DROP;
	}

	has_key = tmd5_key_lookup(iph->daddr, ntohs(th->dest), iph->saddr,
				  &key);

	if (!md5_loc) {
		/* 7.4 tcp_inbound_hash(): unsigned segment for a keyed tuple. */
		if (has_key) {
			atomic_long_inc(&c_rx_missing);
			return NF_DROP;
		}
		return NF_ACCEPT;
	}
	if (!has_key) {
		/* 7.4 tcp_inbound_md5_hash(): MD5 present, no key expected. */
		atomic_long_inc(&c_rx_unexpected);
		return NF_DROP;
	}

	tcp_len = ntohs(iph->tot_len) - iph->ihl * 4;
	if (tcp_len < optlen) {
		atomic_long_inc(&c_rx_badhdr);
		return NF_DROP;
	}
	{
		u8 newhash[TMD5_DIGEST_SIZE];
		struct tmd5_ctx ctx;
		struct tcphdr thcopy = *th;

		tmd5_init(&ctx);
		tmd5_hash_headers(&ctx, iph->daddr, iph->saddr, &thcopy, tcp_len);
		if (tmd5_hash_payload(&ctx, skb, thoff + optlen,
				      tcp_len - optlen)) {
			atomic_long_inc(&c_rx_bad);
			return NF_DROP;
		}
		tmd5_hash_key(&ctx, &key);
		tmd5_final(&ctx, newhash);
		if (tmd5_memneq(md5_loc, newhash, TMD5_DIGEST_SIZE)) {
			atomic_long_inc(&c_rx_bad);
			return NF_DROP;
		}
	}
	atomic_long_inc(&c_rx_ok);
	return NF_ACCEPT;
}

/* ---------------------------------------------------------------------- */
/* enable / disable                                                       */
/* ---------------------------------------------------------------------- */

static int tmd5_enable(void)
{
	int i, rc;

	if (READ_ONCE(tmd5_active))
		return 0;
	if (num_online_cpus() > 1 && !allow_smp)
		return -EPERM;
	if (!allow_patch)
		return -EPERM;
	if (!k_module_alloc || !k_set_memory_x || !k_flush_icache ||
	    !k_patch_text || !k_nf_reg || !k_nf_unreg || !k_init_net ||
	    !k_route_req || !k_make_synack || !k_build_send_pkt || !k_send_reply)
		return -ENOENT;
	mutex_lock(&tmd5_mutex);
	for (i = 0; i < TMD5_H_COUNT; i++) {
		rc = tmd5_hook_prepare(&hooks[i], tmd5_hook_names[i]);
		if (rc)
			goto out_unlock;
	}
	/* All wrappers delegate to the original until active is set, so a
	 * partially patched state is harmless. */
	for (i = 0; i < TMD5_H_COUNT; i++) {
		rc = tmd5_hook_patch(&hooks[i], tmd5_hook_wrappers[i]);
		if (rc)
			goto out_unpatch;
	}
	tmd5_nf_ops.hook = tmd5_nf_hook;
	rc = k_nf_reg((struct net *)k_init_net, &tmd5_nf_ops);
	if (rc)
		goto out_unpatch;
	WRITE_ONCE(tmd5_active, 1);
	mutex_unlock(&tmd5_mutex);
	pr_info("tcp_md5: enabled (8 hooks patched, LOCAL_IN verify registered)\n");
	return 0;
out_unpatch:
	for (i = 0; i < TMD5_H_COUNT; i++)
		tmd5_hook_unpatch(&hooks[i]);
out_unlock:
	mutex_unlock(&tmd5_mutex);
	return rc;
}

static void tmd5_disable(void)
{
	int i;

	mutex_lock(&tmd5_mutex);
	if (!READ_ONCE(tmd5_active)) {
		mutex_unlock(&tmd5_mutex);
		return;
	}
	WRITE_ONCE(tmd5_active, 0);
	if (k_nf_unreg && k_init_net)
		k_nf_unreg((struct net *)k_init_net, &tmd5_nf_ops);
	for (i = 0; i < TMD5_H_COUNT; i++)
		tmd5_hook_unpatch(&hooks[i]);
	mutex_unlock(&tmd5_mutex);
	pr_info("tcp_md5: disabled (hooks restored)\n");
}

/* ---------------------------------------------------------------------- */
/* /proc/tcp_md5                                                          */
/* ---------------------------------------------------------------------- */

static char tmd5_buf[4096];
static char *tmd5_p = tmd5_buf;
static char *tmd5_end = tmd5_buf + sizeof(tmd5_buf) - 1;

static void sb_c(char c) { if (tmd5_p < tmd5_end) *tmd5_p++ = c; *tmd5_p = 0; }
static void sb_s(const char *s) { while (*s) sb_c(*s++); }
static void sb_d(long v)
{
	unsigned long u = v < 0 ? (unsigned long)-v : (unsigned long)v, d = 1;

	if (v < 0)
		sb_c('-');
	while (u / d >= 10)
		d *= 10;
	while (d) { sb_c((char)('0' + (u / d) % 10)); d /= 10; }
}
static void sb_h(unsigned long v)
{
	int sh, st = 0;

	sb_s("0x");
	for (sh = (int)(sizeof(unsigned long) * 8) - 4; sh >= 0; sh -= 4) {
		unsigned n = (v >> sh) & 0xf;
		char c = n < 10 ? (char)('0' + n) : (char)('a' + n - 10);

		if (!st && c == '0' && sh)
			continue;
		st = 1;
		sb_c(c);
	}
}
static void sb_ip(__be32 a)
{
	u32 h = ntohl(a);

	sb_d((h >> 24) & 0xff); sb_c('.');
	sb_d((h >> 16) & 0xff); sb_c('.');
	sb_d((h >> 8) & 0xff); sb_c('.');
	sb_d(h & 0xff);
}
static void sb_keyhex(const u8 *k, u8 len)
{
	static const char hx[] = "0123456789abcdef";
	u8 i;

	for (i = 0; i < len; i++) {
		sb_c(hx[k[i] >> 4]);
		sb_c(hx[k[i] & 0xf]);
	}
}

static bool tmd5_is_ws(char c) { return c == ' ' || c == '\t'; }

static int tmd5_parse_u16(const char *s, u16 *out)
{
	unsigned long v = 0;
	int seen = 0;

	while (*s == ' ' || *s == '\t')
		s++;
	while (*s >= '0' && *s <= '9') {
		v = v * 10 + (unsigned long)(*s - '0');
		if (v > 65535)
			return -EINVAL;
		s++;
		seen = 1;
	}
	while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r')
		s++;
	if (!seen || *s)
		return -EINVAL;
	*out = (u16)v;
	return 0;
}

/* Parse a.b.c.d[/prefix]; returns 0 and the address (network order) + the
 * host-order prefix length. */
static int tmd5_parse_ipv4(const char *s, __be32 *addr, u8 *prefix)
{
	u32 part[4];
	int i = 0, p;
	const char *q = s;

	while (i < 4) {
		u32 v = 0;
		int digits = 0;

		while (*q >= '0' && *q <= '9') {
			v = v * 10 + (u32)(*q - '0');
			if (v > 255)
				return -EINVAL;
			q++;
			digits++;
		}
		if (!digits)
			return -EINVAL;
		part[i++] = v;
		if (i < 4) {
			if (*q != '.')
				return -EINVAL;
			q++;
		}
	}
	p = 32;
	if (*q == '/') {
		int pv = 0, digits = 0;

		q++;
		while (*q >= '0' && *q <= '9') {
			pv = pv * 10 + (*q - '0');
			if (pv > 32)
				return -EINVAL;
			q++;
			digits++;
		}
		if (!digits)
			return -EINVAL;
		p = pv;
	}
	if (*q)
		return -EINVAL;
	*addr = htonl((part[0] << 24) | (part[1] << 16) | (part[2] << 8) |
		      part[3]);
	*prefix = (u8)p;
	return 0;
}

static int tmd5_parse_key(const char *s, u8 *key, u8 *keylen)
{
	int n = 0;

	if (!strncmp(s, "hex:", 4)) {
		const char *h = s + 4;

		while (*h) {
			int hi, lo;
			char a = h[0], b = h[1];

			if (!b)
				return -EINVAL;
			hi = (a >= '0' && a <= '9') ? a - '0' :
			     (a >= 'a' && a <= 'f') ? a - 'a' + 10 :
			     (a >= 'A' && a <= 'F') ? a - 'A' + 10 : -1;
			lo = (b >= '0' && b <= '9') ? b - '0' :
			     (b >= 'a' && b <= 'f') ? b - 'a' + 10 :
			     (b >= 'A' && b <= 'F') ? b - 'A' + 10 : -1;
			if (hi < 0 || lo < 0 || n >= TCP_MD5SIG_MAXKEYLEN)
				return -EINVAL;
			key[n++] = (u8)((hi << 4) | lo);
			h += 2;
		}
		if (n == 0)
			return -EINVAL;
		*keylen = (u8)n;
		return 0;
	}
	while (s[n]) {
		if (n >= TCP_MD5SIG_MAXKEYLEN)
			return -EINVAL;
		key[n] = (u8)s[n];
		n++;
	}
	if (n == 0)
		return -EINVAL;
	*keylen = (u8)n;
	return 0;
}

static __be32 tmd5_prefix_mask(u8 prefixlen)
{
	u32 m = prefixlen ? (0xFFFFFFFFU << (32 - prefixlen)) : 0;

	return htonl(m);
}

/* add/del <lport|*> [<laddr>] <raddr>[/<prefix>] [<key>] */
static int tmd5_key_cmd(char **tok, int ntok, bool is_add)
{
	u16 lport = 0;
	u8 lport_set = 0, laddr_set = 0, prefixlen = 32;
	__be32 laddr = 0, raddr = 0, mask;
	u8 key[TCP_MD5SIG_MAXKEYLEN];
	u8 keylen = 0;
	int i, rc, raddr_idx;

	if (ntok < (is_add ? 4 : 3) || ntok > (is_add ? 5 : 4))
		return -EINVAL;
	if (strcmp(tok[1], "*") != 0) {
		rc = tmd5_parse_u16(tok[1], &lport);
		if (rc)
			return rc;
		lport_set = 1;
	}
	if (ntok == (is_add ? 5 : 4)) {
		rc = tmd5_parse_ipv4(tok[2], &laddr, &prefixlen);
		if (rc)
			return rc;
		/* a laddr has no /prefix; full match only */
		if (prefixlen != 32)
			return -EINVAL;
		laddr_set = 1;
		raddr_idx = 3;
		prefixlen = 32;
		/* the address prefix belongs to raddr, parsed next */
	} else {
		raddr_idx = 2;
	}
	rc = tmd5_parse_ipv4(tok[raddr_idx], &raddr, &prefixlen);
	if (rc)
		return rc;
	mask = tmd5_prefix_mask(prefixlen);
	if (is_add) {
		rc = tmd5_parse_key(tok[raddr_idx + 1], key, &keylen);
		if (rc)
			return rc;
	}

	spin_lock_irq(&tmd5_key_lock);
	if (!is_add) {
		for (i = 0; i < TMD5_MAX_KEYS; i++) {
			struct tmd5_key *k = &tmd5_keys[i];

			if (!k->used)
				continue;
			if (k->lport_set != lport_set ||
			    (lport_set && k->lport != lport))
				continue;
			if (k->laddr_set != laddr_set ||
			    (laddr_set && k->laddr != laddr))
				continue;
			if (k->raddr != raddr || k->prefixlen != prefixlen)
				continue;
			k->used = 0;
			tmd5_wipe(k, sizeof(*k));
		}
		spin_unlock_irq(&tmd5_key_lock);
		return 0;
	}
	/* replace an identical selector, else take a free slot */
	for (i = -1; i < TMD5_MAX_KEYS; i++) {
		struct tmd5_key *k;

		if (i >= 0) {
			k = &tmd5_keys[i];
			if (!k->used ||
			    k->lport_set != lport_set ||
			    (lport_set && k->lport != lport) ||
			    k->laddr_set != laddr_set ||
			    (laddr_set && k->laddr != laddr) ||
			    k->raddr != raddr || k->prefixlen != prefixlen)
				continue;
		} else {
			break;
		}
		k->keylen = keylen;
		memcpy(k->key, key, keylen);
		spin_unlock_irq(&tmd5_key_lock);
		return 0;
	}
	for (i = 0; i < TMD5_MAX_KEYS; i++) {
		struct tmd5_key *k = &tmd5_keys[i];

		if (k->used)
			continue;
		memset(k, 0, sizeof(*k));
		k->used = 1;
		k->laddr_set = laddr_set;
		k->lport_set = lport_set;
		k->prefixlen = prefixlen;
		k->laddr = laddr;
		k->raddr = raddr;
		k->mask = mask;
		k->lport = lport;
		k->keylen = keylen;
		memcpy(k->key, key, keylen);
		spin_unlock_irq(&tmd5_key_lock);
		return 0;
	}
	spin_unlock_irq(&tmd5_key_lock);
	return -ENOSPC;
}

static ssize_t tmd5_read(struct file *f, char __user *buf, size_t len,
			 loff_t *off)
{
	unsigned long flags;
	int i;

	(void)f;
	mutex_lock(&tmd5_mutex);
	tmd5_p = tmd5_buf;
	sb_s("tcp_md5 active="); sb_d(READ_ONCE(tmd5_active));
	sb_s(" allow_patch="); sb_d(allow_patch);
	sb_s(" hooks_patched=");
	{
		int np = 0;

		for (i = 0; i < TMD5_H_COUNT; i++)
			np += hooks[i].patched ? 1 : 0;
		sb_d(np);
	}
	sb_c('\n');
	sb_s("counters: tx_signed="); sb_d(atomic_long_read(&c_tx_signed));
	sb_s(" tx_nokey="); sb_d(atomic_long_read(&c_tx_nokey));
	sb_s(" tx_fail="); sb_d(atomic_long_read(&c_tx_fail));
	sb_s(" rx_ok="); sb_d(atomic_long_read(&c_rx_ok));
	sb_s(" rx_bad="); sb_d(atomic_long_read(&c_rx_bad));
	sb_s(" rx_missing="); sb_d(atomic_long_read(&c_rx_missing));
	sb_s(" rx_unexpected="); sb_d(atomic_long_read(&c_rx_unexpected));
	sb_s(" rx_badhdr="); sb_d(atomic_long_read(&c_rx_badhdr));
	sb_s(" rst_signed="); sb_d(atomic_long_read(&c_rst_signed));
	sb_s(" ack_signed="); sb_d(atomic_long_read(&c_ack_signed));
	sb_s(" bpf_delegated="); sb_d(atomic_long_read(&c_bpf_delegated));
	sb_s(" bpf_conflict="); sb_d(atomic_long_read(&c_bpf_conflict));
	sb_s(" digest_lookup_miss=");
	sb_d(atomic_long_read(&c_digest_lookup_miss));
	sb_c('\n');
	for (i = 0; i < TMD5_H_COUNT; i++) {
		sb_s("hook "); sb_s(tmd5_hook_names[i]);
		sb_s(" target="); sb_h(hooks[i].target);
		sb_s(" tramp="); sb_h((unsigned long)hooks[i].tramp);
		sb_s(" n_copy="); sb_d(hooks[i].n_copy);
		sb_s(" patched="); sb_d(hooks[i].patched);
		sb_c('\n');
	}
	spin_lock_irqsave(&tmd5_key_lock, flags);
	for (i = 0; i < TMD5_MAX_KEYS; i++) {
		struct tmd5_key *k = &tmd5_keys[i];

		if (!k->used)
			continue;
		sb_s("key lport=");
		if (k->lport_set)
			sb_d(k->lport);
		else
			sb_c('*');
		sb_s(" laddr=");
		if (k->laddr_set)
			sb_ip(k->laddr);
		else
			sb_c('*');
		sb_s(" raddr="); sb_ip(k->raddr);
		sb_s("/"); sb_d(k->prefixlen);
		sb_s(" keylen="); sb_d(k->keylen);
		sb_s(" key="); sb_keyhex(k->key, k->keylen);
		sb_c('\n');
	}
	spin_unlock_irqrestore(&tmd5_key_lock, flags);
	sb_s("cmds: enable | disable | add <lport|*> [<laddr>] <raddr>[/<prefix>] <key|hex:..> | del <lport|*> [<laddr>] <raddr>[/<prefix>] | flush | 0\n");
	mutex_unlock(&tmd5_mutex);
	if (!k_srb)
		return -EIO;
	return k_srb(buf, len, off, tmd5_buf, (size_t)(tmd5_p - tmd5_buf));
}

static ssize_t tmd5_write(struct file *f, const char __user *ubuf, size_t len,
			  loff_t *pp)
{
	char tmp[192];
	char *tok[6];
	int ntok = 0, rc = 0, i;
	long n;
	char *p;

	(void)f;
	if (!k_swb)
		return -EIO;
	n = k_swb(tmp, sizeof(tmp) - 1, pp, ubuf, len);
	if (n < 0)
		return n;
	if ((size_t)n < (size_t)len)
		return -EINVAL;	/* overlong proc write line */
	tmp[n] = 0;
	while (n > 0 && (tmp[n - 1] == '\n' || tmp[n - 1] == '\r' ||
			 tmp[n - 1] == ' ' || tmp[n - 1] == '\t'))
		tmp[--n] = 0;
	p = tmp;
	while (ntok < 6) {
		while (*p && tmd5_is_ws(*p))
			p++;
		if (!*p)
			break;
		tok[ntok++] = p;
		while (*p && !tmd5_is_ws(*p))
			p++;
		if (*p)
			*p++ = 0;
	}
	if (ntok == 0)
		return -EINVAL;

	if (!strcmp(tok[0], "enable")) {
		rc = tmd5_enable();
	} else if (!strcmp(tok[0], "disable")) {
		tmd5_disable();
	} else if (!strcmp(tok[0], "add") && ntok >= 4) {
		rc = tmd5_key_cmd(tok, ntok, true);
	} else if (!strcmp(tok[0], "del") && ntok >= 3) {
		rc = tmd5_key_cmd(tok, ntok, false);
	} else if (!strcmp(tok[0], "flush")) {
		spin_lock_irq(&tmd5_key_lock);
		for (i = 0; i < TMD5_MAX_KEYS; i++) {
			if (tmd5_keys[i].used) {
				tmd5_wipe(&tmd5_keys[i], sizeof(tmd5_keys[i]));
			}
		}
		spin_unlock_irq(&tmd5_key_lock);
	} else if (!strcmp(tok[0], "0")) {
		atomic_long_set(&c_tx_signed, 0);
		atomic_long_set(&c_tx_nokey, 0);
		atomic_long_set(&c_tx_fail, 0);
		atomic_long_set(&c_rx_ok, 0);
		atomic_long_set(&c_rx_bad, 0);
		atomic_long_set(&c_rx_missing, 0);
		atomic_long_set(&c_rx_unexpected, 0);
		atomic_long_set(&c_rx_badhdr, 0);
		atomic_long_set(&c_rst_signed, 0);
		atomic_long_set(&c_ack_signed, 0);
		atomic_long_set(&c_bpf_delegated, 0);
		atomic_long_set(&c_bpf_conflict, 0);
		atomic_long_set(&c_digest_lookup_miss, 0);
	} else {
		rc = -EINVAL;
	}
	if (rc)
		return rc;
	return (ssize_t)len;
}

static const struct proc_ops tmd5_pops = {
	.proc_read = tmd5_read,
	.proc_write = tmd5_write,
};

/* ---------------------------------------------------------------------- */
/* init / exit                                                            */
/* ---------------------------------------------------------------------- */

static int __init tmd5_mod_init(void)
{
	proc_create_fn pcreate;

	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) {
		pr_err("tcp_md5: no kallsyms_lookup_name\n");
		return -ENOENT;
	}
	k_proc_remove = (proc_remove_fn)kln("proc_remove");
	k_srb = (srb_fn)kln("simple_read_from_buffer");
	k_swb = (swb_fn)kln("simple_write_to_buffer");
	pcreate = (proc_create_fn)kln("proc_create");
	k_module_alloc = (module_alloc_fn)kln("module_alloc");
	k_set_memory_x = (set_memory_x_fn)kln("set_memory_x");
	k_flush_icache = (flush_icache_fn)kln("__flush_icache_range");
	k_patch_text = (patch_text_fn)kln("aarch64_insn_patch_text");
	k_nf_reg = (nf_reg_fn)kln("nf_register_net_hook");
	k_nf_unreg = (nf_unreg_fn)kln("nf_unregister_net_hook");
	k_bpf_sock_ops = (bpf_sock_ops_fn)kln("__cgroup_bpf_run_filter_sock_ops");
	k_cgroup_bpf_key = (struct static_key_false *)kln("cgroup_bpf_enabled_key");
	k_tcp_tx_delay_key = (struct static_key_false *)kln("tcp_tx_delay_enabled");
	k_ktime_get = (ktime_t (*)(void))kln("ktime_get");
	k_init_net = (void *)kln("init_net");
	k_tracepoint_reset = (void *)kln("__tracepoint_tcp_send_reset");
	k_traceiter_reset = (void *)kln("__traceiter_tcp_send_reset.cfi_jt");
	k_route_req = (route_req_fn_t)kln("inet_csk_route_req");
	k_make_synack = (make_synack_fn_t)kln("tcp_make_synack");
	k_build_send_pkt = (build_send_pkt_fn_t)kln("ip_build_and_send_pkt");
	k_send_reply = (send_unicast_reply_fn_t)kln("ip_send_unicast_reply");
	if (pcreate && k_srb)
		tmd5_pde = pcreate("tcp_md5", 0600, NULL, &tmd5_pops);
	pr_err("tcp_md5: ready proc=%d allow_patch=%d patch=%px nf=%px bpf=%px\n",
	       tmd5_pde != NULL, allow_patch, (void *)k_patch_text,
	       (void *)k_nf_reg, (void *)k_bpf_sock_ops);
	return 0;
}

static void __exit tmd5_mod_exit(void)
{
	tmd5_disable();
	if (tmd5_pde && k_proc_remove)
		k_proc_remove(tmd5_pde);
	pr_err("tcp_md5: exit\n");
}

module_init(tmd5_mod_init);
module_exit(tmd5_mod_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-009 TCP MD5SIG (RFC 2385) backport: 7.4 port independent of CONFIG_TCP_MD5SIG");
MODULE_AUTHOR("h2");
