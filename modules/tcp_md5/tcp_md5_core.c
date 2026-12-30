// tcp_md5 — F-009: own TCP MD5SIG (RFC 2385) + TCP-AO (RFC 5925/5926)
// implementation for IPv4 and IPv6 that works although the reference kernel
// is built with CONFIG_TCP_MD5SIG=n and CONFIG_TCP_AO=n.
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
// TCP-AO port from 7.4 net/ipv4/tcp_ao.c + net/ipv6/tcp_ao.c + tcp_output.c:
// RFC 5926 KDF (counter=1, label="TCP-AO", 4/6 context, outlen=digest*8),
// traffic keys, SNE, pseudo-header, header/payload hash, kind-29 option,
// keyid lookup (sndid/rcvid), algorithm enum 1=HMAC-SHA1, 2=HMAC-SHA256,
// 3=AES-128-CMAC. Crypto is self-contained (MD5, SHA-1, SHA-256, HMAC,
// AES-128 + CMAC RFC 4493), checked against RFC vectors and OpenSSL.
//
// Scope: IPv4 + IPv6, MD5 + TCP-AO. CONFIG_SMC / CONFIG_MPTCP are not set
// on the reference kernel, so smc_/mptcp_ option blocks are compile-time
// no-ops. cgroup BPF header-option programs are handled by delegating to
// the original kernel option builder when no key applies to the socket.
//
// Control surface (/proc/tcp_md5, 0600):
//   echo enable                       -> install trampolines + v4/v6 LOCAL_IN
//                                        verify hooks (needs allow_patch=1)
//   echo disable                      -> stop checking/signing, unpatch
//   echo add <lport|*> [<laddr>] <raddr>[/<prefix>] <key|hex:...>
//   echo ao add <lport|*> [<laddr>] <raddr>[/<prefix6>] <algo> <keyid> <maclen> <key>
//   echo ao del <lport|*> [<laddr>] <raddr>[/<prefix6>]
//   echo del / flush / 0              -> delete keys, drop all, reset counters
//   cat  /proc/tcp_md5                -> state, counters, hook table, keys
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
#include <linux/netfilter_ipv6.h>
#include <linux/ipv6.h>
#include <linux/bitops.h>
#include <asm/unaligned.h>
#include <net/ipv6.h>
#include <net/ip6_checksum.h>
#include <net/ip6_route.h>
#include <net/inet6_connection_sock.h>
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
/* TCP-AO constants + self-contained crypto (RFC 5925/5926)               */
/* ---------------------------------------------------------------------- */

#define TMD5_AO_ALGO_HMAC_SHA1		1
#define TMD5_AO_ALGO_HMAC_SHA256	2
#define TMD5_AO_ALGO_CMAC_AES128	3
#define TMD5_AO_DIGEST_MAX		32
#define TMD5_AO_KEYF_EXCLUDE_OPT	2
#define TMD5_OPT_AO			29
#define TMD5_AO_MAXKEYLEN		80
#define TMD5_AO_MACLEN_DEFAULT		12

struct tmd5_ao_hdr {
	u8 kind;
	u8 length;
	u8 keyid;
	u8 rnext_keyid;
};

static inline unsigned int tmd5_ao_digest_size(u8 algo)
{
	switch (algo) {
	case TMD5_AO_ALGO_HMAC_SHA1:	return 20;
	case TMD5_AO_ALGO_HMAC_SHA256:	return 32;
	case TMD5_AO_ALGO_CMAC_AES128:	return 16;
	default:			return 0;
	}
}

static inline unsigned int tmd5_ao_len_aligned(u8 maclen)
{
	return (maclen + sizeof(struct tmd5_ao_hdr) + 3U) & ~3U;
}

/* --- SHA-1 (FIPS 180-1), used by HMAC-SHA1 ---------------------------- */
struct tmd5_sha1_ctx {
	u32 h[5];
	unsigned long long bytes;
	u8 buf[64];
};

static void tmd5_sha1_block(struct tmd5_sha1_ctx *c, const u8 *p)
{
	u32 w[80];
	unsigned int i;
	u32 a, b, cc, d, e;

	for (i = 0; i < 16; i++)
		w[i] = get_unaligned_be32(p + i * 4);
	for (i = 16; i < 80; i++)
		w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
	a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4];
	for (i = 0; i < 80; i++) {
		u32 f, k, tmp;

		if (i < 20) { f = (b & cc) | (~b & d); k = 0x5a827999U; }
		else if (i < 40) { f = b ^ cc ^ d; k = 0x6ed9eba1U; }
		else if (i < 60) { f = (b & cc) | (b & d) | (cc & d); k = 0x8f1bbcdcU; }
		else { f = b ^ cc ^ d; k = 0xca62c1d6U; }
		tmp = rol32(a, 5) + f + e + k + w[i];
		e = d; d = cc; cc = rol32(b, 30); b = a; a = tmp;
	}
	c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e;
}

static void tmd5_sha1_init(struct tmd5_sha1_ctx *c)
{
	c->h[0] = 0x67452301U; c->h[1] = 0xefcdab89U; c->h[2] = 0x98badcfeU;
	c->h[3] = 0x10325476U; c->h[4] = 0xc3d2e1f0U;
	c->bytes = 0;
}

static void tmd5_sha1_update(struct tmd5_sha1_ctx *c, const u8 *data, size_t len)
{
	size_t off = (size_t)(c->bytes & 63);

	c->bytes += len;
	if (off) {
		size_t n = min_t(size_t, 64 - off, len);

		memcpy(c->buf + off, data, n);
		data += n;
		len -= n;
		if (off + n == 64)
			tmd5_sha1_block(c, c->buf);
	}
	while (len >= 64) {
		tmd5_sha1_block(c, data);
		data += 64;
		len -= 64;
	}
	if (len)
		memcpy(c->buf, data, len);
}

static void tmd5_sha1_final(struct tmd5_sha1_ctx *c, u8 out[20])
{
	unsigned long long bits = c->bytes * 8;
	size_t off = (size_t)(c->bytes & 63);
	int i;

	c->buf[off++] = 0x80;
	if (off > 56) {
		while (off < 64)
			c->buf[off++] = 0;
		tmd5_sha1_block(c, c->buf);
		off = 0;
	}
	while (off < 56)
		c->buf[off++] = 0;
	put_unaligned_be64(bits, c->buf + 56);
	tmd5_sha1_block(c, c->buf);
	for (i = 0; i < 5; i++)
		put_unaligned_be32(c->h[i], out + i * 4);
}

/* --- SHA-256 (FIPS 180-4), used by HMAC-SHA256 ------------------------ */
static const u32 tmd5_sha256_k[64] = {
	0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U,
	0x923f82a4U, 0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
	0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U,
	0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
	0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U,
	0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
	0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
	0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
	0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU,
	0x5b9cca4fU, 0x682e6ff3U, 0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
	0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

struct tmd5_sha256_ctx {
	u32 h[8];
	unsigned long long bytes;
	u8 buf[64];
};

static void tmd5_sha256_block(struct tmd5_sha256_ctx *c, const u8 *p)
{
	u32 w[64], a, b, cc, d, e, f, g, h;
	unsigned int i;

	for (i = 0; i < 16; i++)
		w[i] = get_unaligned_be32(p + i * 4);
	for (i = 16; i < 64; i++) {
		u32 s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
		u32 s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);

		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
	e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
	for (i = 0; i < 64; i++) {
		u32 s1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
		u32 ch = (e & f) ^ (~e & g);
		u32 t1 = h + s1 + ch + tmd5_sha256_k[i] + w[i];
		u32 s0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
		u32 maj = (a & b) ^ (a & cc) ^ (b & cc);
		u32 t2 = s0 + maj;

		h = g; g = f; f = e; e = d + t1;
		d = cc; cc = b; b = a; a = t1 + t2;
	}
	c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
	c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void tmd5_sha256_init(struct tmd5_sha256_ctx *c)
{
	c->h[0] = 0x6a09e667U; c->h[1] = 0xbb67ae85U;
	c->h[2] = 0x3c6ef372U; c->h[3] = 0xa54ff53aU;
	c->h[4] = 0x510e527fU; c->h[5] = 0x9b05688cU;
	c->h[6] = 0x1f83d9abU; c->h[7] = 0x5be0cd19U;
	c->bytes = 0;
}

static void tmd5_sha256_update(struct tmd5_sha256_ctx *c, const u8 *data, size_t len)
{
	size_t off = (size_t)(c->bytes & 63);

	c->bytes += len;
	if (off) {
		size_t n = min_t(size_t, 64 - off, len);

		memcpy(c->buf + off, data, n);
		data += n;
		len -= n;
		if (off + n == 64)
			tmd5_sha256_block(c, c->buf);
	}
	while (len >= 64) {
		tmd5_sha256_block(c, data);
		data += 64;
		len -= 64;
	}
	if (len)
		memcpy(c->buf, data, len);
}

static void tmd5_sha256_final(struct tmd5_sha256_ctx *c, u8 out[32])
{
	unsigned long long bits = c->bytes * 8;
	size_t off = (size_t)(c->bytes & 63);
	int i;

	c->buf[off++] = 0x80;
	if (off > 56) {
		while (off < 64)
			c->buf[off++] = 0;
		tmd5_sha256_block(c, c->buf);
		off = 0;
	}
	while (off < 56)
		c->buf[off++] = 0;
	put_unaligned_be64(bits, c->buf + 56);
	tmd5_sha256_block(c, c->buf);
	for (i = 0; i < 8; i++)
		put_unaligned_be32(c->h[i], out + i * 4);
}

/* --- AES-128 block encrypt (FIPS-197) + CMAC (RFC 4493) -------------- */
static const u8 tmd5_aes_sbox[256] = {
	0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
	0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
	0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
	0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
	0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
	0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
	0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
	0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
	0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
	0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
	0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
	0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
	0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
	0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
	0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
	0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
	0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f,
	0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
	0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
	0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
	0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
	0xb0, 0x54, 0xbb, 0x16,
};

struct tmd5_aes_ctx {
	u8 rk[11][16];
};

static u8 tmd5_xtime(u8 x)
{
	return (u8)((x << 1) ^ ((x & 0x80) ? 0x1b : 0));
}

static void tmd5_aes128_setkey(struct tmd5_aes_ctx *ctx, const u8 key[16])
{
	u8 w[44][4];
	unsigned int i;
	int j;

	memcpy(w, key, 16);
	for (i = 4; i < 44; i++) {
		u8 t[4];

		memcpy(t, w[i - 1], 4);
		if (!(i % 4)) {
			u8 tmp = t[0];
			u8 rcon = 1;

			for (j = 1; j < (int)(i / 4); j++)
				rcon = tmd5_xtime(rcon);
			t[0] = tmd5_aes_sbox[t[1]] ^ rcon;
			t[1] = tmd5_aes_sbox[t[2]];
			t[2] = tmd5_aes_sbox[t[3]];
			t[3] = tmd5_aes_sbox[tmp];
		}
		for (j = 0; j < 4; j++)
			w[i][j] = w[i - 4][j] ^ t[j];
	}
	for (i = 0; i < 11; i++)
		memcpy(ctx->rk[i], w[4 * i], 16);
}

static void tmd5_aes128_encrypt(const struct tmd5_aes_ctx *ctx,
				const u8 in[16], u8 out[16])
{
	u8 s[16];
	int round, i, r;

	for (i = 0; i < 16; i++)
		s[i] = in[i] ^ ctx->rk[0][i];
	for (round = 1; round <= 10; round++) {
		for (i = 0; i < 16; i++)
			s[i] = tmd5_aes_sbox[s[i]];
		/* ShiftRows: row r (r=1..3) rotates left by r in column-major state */
		for (r = 1; r < 4; r++) {
			u8 t[4];

			for (i = 0; i < 4; i++)
				t[i] = s[r + 4 * ((i + r) & 3)];
			for (i = 0; i < 4; i++)
				s[r + 4 * i] = t[i];
		}
		if (round < 10) {
			for (i = 0; i < 4; i++) {
				u8 *c = s + 4 * i;
				u8 a0 = c[0], a1 = c[1], a2 = c[2], a3 = c[3];

				c[0] = tmd5_xtime(a0 ^ a1) ^ a1 ^ a2 ^ a3;
				c[1] = a0 ^ tmd5_xtime(a1 ^ a2) ^ a2 ^ a3;
				c[2] = a0 ^ a1 ^ tmd5_xtime(a2 ^ a3) ^ a3;
				c[3] = a0 ^ a1 ^ a2 ^ tmd5_xtime(a3 ^ a0);
			}
		}
		for (i = 0; i < 16; i++)
			s[i] ^= ctx->rk[round][i];
	}
	memcpy(out, s, 16);
}

struct tmd5_cmac_ctx {
	struct tmd5_aes_ctx aes;
	u8 k1[16], k2[16];
	u8 x[16], buf[16];
	unsigned int buflen;
};

static void tmd5_cmac_double(const u8 in[16], u8 out[16])
{
	u8 carry = in[0] & 0x80;
	int i;

	for (i = 0; i < 15; i++)
		out[i] = (u8)((in[i] << 1) | (in[i + 1] >> 7));
	out[15] = (u8)(in[15] << 1);
	if (carry)
		out[15] ^= 0x87;
}

static void tmd5_cmac_init(struct tmd5_cmac_ctx *c, const u8 key[16])
{
	u8 l[16];

	memset(c, 0, sizeof(*c));
	tmd5_aes128_setkey(&c->aes, key);
	memset(l, 0, 16);
	tmd5_aes128_encrypt(&c->aes, l, l);
	tmd5_cmac_double(l, c->k1);
	tmd5_cmac_double(c->k1, c->k2);
}

static void tmd5_cmac_update(struct tmd5_cmac_ctx *c, const u8 *data, size_t len)
{
	while (len) {
		unsigned int n;
		int i;

		/* Keep the final (partial or complete) block buffered so
		 * cmac_final() can pick K1 vs K2 per RFC 4493. */
		if (c->buflen == 16) {
			for (i = 0; i < 16; i++)
				c->x[i] ^= c->buf[i];
			tmd5_aes128_encrypt(&c->aes, c->x, c->x);
			c->buflen = 0;
		}
		n = min_t(size_t, 16 - c->buflen, len);
		memcpy(c->buf + c->buflen, data, n);
		c->buflen += n;
		data += n;
		len -= n;
	}
}

static void tmd5_cmac_final(struct tmd5_cmac_ctx *c, u8 out[16])
{
	const u8 *k = c->buflen == 16 ? c->k1 : c->k2;
	int i;

	if (c->buflen < 16)
		c->buf[c->buflen++] = 0x80;
	while (c->buflen < 16)
		c->buf[c->buflen++] = 0;
	for (i = 0; i < 16; i++)
		c->x[i] ^= c->buf[i] ^ k[i];
	tmd5_aes128_encrypt(&c->aes, c->x, out);
}

/* --- Generic MAC context: HMAC-SHA1 / HMAC-SHA256 / AES-128-CMAC ------ */
struct tmd5_mac_ctx {
	u8 algo;
	u8 tkey[TMD5_AO_DIGEST_MAX];
	union {
		struct {
			u8 ipad[64], opad[64];
			struct tmd5_sha1_ctx sha1;
		} h1;
		struct {
			u8 ipad[64], opad[64];
			struct tmd5_sha256_ctx sha256;
		} h256;
		struct tmd5_cmac_ctx cmac;
	} u;
};

static void tmd5_mac_init(struct tmd5_mac_ctx *c, u8 algo, const u8 *tkey)
{
	unsigned int dsize = tmd5_ao_digest_size(algo);
	unsigned int i;

	c->algo = algo;
	memset(c->tkey, 0, sizeof(c->tkey));
	if (dsize)
		memcpy(c->tkey, tkey, dsize);
	if (algo == TMD5_AO_ALGO_HMAC_SHA1) {
		for (i = 0; i < 64; i++) {
			u8 b = i < dsize ? c->tkey[i] : 0;

			c->u.h1.ipad[i] = b ^ 0x36;
			c->u.h1.opad[i] = b ^ 0x5c;
		}
		tmd5_sha1_init(&c->u.h1.sha1);
		tmd5_sha1_update(&c->u.h1.sha1, c->u.h1.ipad, 64);
	} else if (algo == TMD5_AO_ALGO_HMAC_SHA256) {
		for (i = 0; i < 64; i++) {
			u8 b = i < dsize ? c->tkey[i] : 0;

			c->u.h256.ipad[i] = b ^ 0x36;
			c->u.h256.opad[i] = b ^ 0x5c;
		}
		tmd5_sha256_init(&c->u.h256.sha256);
		tmd5_sha256_update(&c->u.h256.sha256, c->u.h256.ipad, 64);
	} else if (algo == TMD5_AO_ALGO_CMAC_AES128) {
		tmd5_cmac_init(&c->u.cmac, c->tkey);
	}
}

static void tmd5_mac_update(struct tmd5_mac_ctx *c, const u8 *data, size_t len)
{
	if (c->algo == TMD5_AO_ALGO_HMAC_SHA1)
		tmd5_sha1_update(&c->u.h1.sha1, data, len);
	else if (c->algo == TMD5_AO_ALGO_HMAC_SHA256)
		tmd5_sha256_update(&c->u.h256.sha256, data, len);
	else if (c->algo == TMD5_AO_ALGO_CMAC_AES128)
		tmd5_cmac_update(&c->u.cmac, data, len);
}

static void tmd5_mac_final(struct tmd5_mac_ctx *c, u8 out[TMD5_AO_DIGEST_MAX])
{
	u8 inner[TMD5_AO_DIGEST_MAX];

	if (c->algo == TMD5_AO_ALGO_HMAC_SHA1) {
		tmd5_sha1_final(&c->u.h1.sha1, inner);
		tmd5_sha1_init(&c->u.h1.sha1);
		tmd5_sha1_update(&c->u.h1.sha1, c->u.h1.opad, 64);
		tmd5_sha1_update(&c->u.h1.sha1, inner, 20);
		tmd5_sha1_final(&c->u.h1.sha1, out);
	} else if (c->algo == TMD5_AO_ALGO_HMAC_SHA256) {
		tmd5_sha256_final(&c->u.h256.sha256, inner);
		tmd5_sha256_init(&c->u.h256.sha256);
		tmd5_sha256_update(&c->u.h256.sha256, c->u.h256.opad, 64);
		tmd5_sha256_update(&c->u.h256.sha256, inner, 32);
		tmd5_sha256_final(&c->u.h256.sha256, out);
	} else if (c->algo == TMD5_AO_ALGO_CMAC_AES128) {
		tmd5_cmac_final(&c->u.cmac, out);
	}
}

/* ---------------------------------------------------------------------- */
/* Key record shared by the hashing helpers and the key table             */
/* ---------------------------------------------------------------------- */

#define TMD5_MAX_KEYS	64

struct tmd5_key {
	u8 used;
	u8 family;		/* AF_INET or AF_INET6 */
	u8 ao;			/* 1 = TCP-AO key (RFC 5925), 0 = MD5 */
	u8 laddr_set;
	u8 lport_set;
	u8 prefixlen;		/* IPv4 peer prefix, 0..32 */
	u8 prefixlen6;		/* IPv6 peer prefix, 0..128 */
	u8 algo;		/* 1=HMAC-SHA1, 2=HMAC-SHA256, 3=AES-128-CMAC */
	u8 maclen;		/* AO MAC length, 1..digest_size */
	u8 sndid;		/* AO send keyid */
	u8 rcvid;		/* AO receive keyid */
	u8 keyflags;		/* TMD5_AO_KEYF_* */
	u8 keylen;
	__be32 laddr;
	__be32 raddr;
	__be32 mask;
	struct in6_addr laddr6;
	struct in6_addr raddr6;
	struct in6_addr mask6;
	u16 lport;		/* host order */
	u8 key[TMD5_AO_MAXKEYLEN];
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

struct tmd5_pseudohdr6 {
	struct in6_addr saddr;
	struct in6_addr daddr;
	__be32 len;
	u8 zero[3];
	u8 nexthdr;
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

/* RFC 2460 IPv6 pseudo-header + TCP header with check=0 (MD5). */
static void tmd5_hash_headers6(struct tmd5_ctx *ctx,
			       const struct in6_addr *daddr,
			       const struct in6_addr *saddr,
			       const struct tcphdr *th, int nbytes)
{
	struct {
		struct tmd5_pseudohdr6 ip;
		struct tcphdr tcp;
	} h;

	h.ip.saddr = *saddr;
	h.ip.daddr = *daddr;
	h.ip.len = cpu_to_be32((u32)nbytes);
	memset(h.ip.zero, 0, sizeof(h.ip.zero));
	h.ip.nexthdr = IPPROTO_TCP;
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

/* 7.4 tcp_md5_hash_skb_data(): hash [offset, offset+len) over linear data,
 * page frags and frag_list via skb_copy_bits(). */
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

static int tmd5_mac_payload(struct tmd5_mac_ctx *ctx,
			    const struct sk_buff *skb,
			    unsigned int offset, unsigned int len)
{
	u8 tmp[160];
	unsigned int done = 0;

	while (done < len) {
		unsigned int n = min_t(unsigned int, len - done, sizeof(tmp));

		if (skb_copy_bits(skb, (int)(offset + done), tmp, (int)n))
			return -EFAULT;
		tmd5_mac_update(ctx, tmp, n);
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

static int tmd5_memneq(const u8 *a, const u8 *b, size_t len);

/* Verify a 16-byte MD5 digest over a received IPv4 segment. */
static int tmd5_md5_verify_skb(const u8 *hash, const struct tmd5_key *key,
			       __be32 daddr, __be32 saddr,
			       const struct sk_buff *skb, const struct tcphdr *th)
{
	u8 newhash[TMD5_DIGEST_SIZE];
	unsigned int hlen = th->doff << 2;
	unsigned int off = (unsigned int)((const u8 *)th - skb->data);
	unsigned int tcp_len = skb->len - off;
	struct tmd5_ctx ctx;

	if (th->doff < 5 || hlen > tcp_len)
		return -EINVAL;
	tmd5_init(&ctx);
	tmd5_hash_headers(&ctx, daddr, saddr, th, (int)tcp_len);
	if (tcp_len > hlen &&
	    tmd5_hash_payload(&ctx, skb, off + hlen, tcp_len - hlen))
		return -EFAULT;
	tmd5_hash_key(&ctx, key);
	tmd5_final(&ctx, newhash);
	return tmd5_memneq(hash, newhash, TMD5_DIGEST_SIZE) ? -EINVAL : 0;
}

static void tmd5_hash_hdr6(u8 out[TMD5_DIGEST_SIZE], const struct tmd5_key *key,
			   const struct in6_addr *daddr,
			   const struct in6_addr *saddr, const struct tcphdr *th)
{
	struct tmd5_ctx ctx;

	tmd5_init(&ctx);
	tmd5_hash_headers6(&ctx, daddr, saddr, th, th->doff << 2);
	tmd5_hash_key(&ctx, key);
	tmd5_final(&ctx, out);
}

/* 7.4 tcp_do_parse_auth_options(): MD5 (kind 19, len 18) and AO (kind 29,
 * len 4+maclen). Returns -EINVAL on a malformed header, -EEXIST on
 * duplicate auth options, 0 otherwise. */
static int tmd5_parse_auth_options(const struct tcphdr *th,
				   const u8 **md5_hash,
				   const struct tmd5_ao_hdr **aoh)
{
	int length = (th->doff << 2) - (int)sizeof(*th);
	const u8 *ptr = (const u8 *)(th + 1);

	*md5_hash = NULL;
	*aoh = NULL;
	while (length > 0) {
		int opcode = *ptr++;
		int opsize;

		if (opcode == TCPOPT_EOL)
			return 0;
		if (opcode == TCPOPT_NOP) {
			length--;
			continue;
		}
		if (length < 1)
			return -EINVAL;
		opsize = *ptr++;
		if (opsize < 2 || opsize > length)
			return -EINVAL;
		if (opcode == TCPOPT_MD5SIG) {
			if (opsize != TCPOLEN_MD5SIG || *md5_hash || *aoh)
				return -EINVAL;
			*md5_hash = ptr;
		} else if (opcode == TMD5_OPT_AO) {
			if (opsize < 5 || *md5_hash || *aoh)
				return -EINVAL;
			*aoh = (const struct tmd5_ao_hdr *)(ptr - 2);
		}
		ptr += opsize - 2;
		length -= opsize;
	}
	return 0;
}

static int tmd5_parse_options(const struct tcphdr *th, const u8 **md5_hash)
{
	const struct tmd5_ao_hdr *aoh = NULL;

	return tmd5_parse_auth_options(th, md5_hash, &aoh);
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
/* TCP-AO KDF (RFC 5926) + hash (7.4 tcp_ao.c)                            */
/* ---------------------------------------------------------------------- */

static void tmd5_ao_kdf(const struct tmd5_key *key, u8 *tkey, int family,
			const void *saddr, const void *daddr,
			__be16 sport, __be16 dport, __be32 sisn, __be32 disn)
{
	u8 input[1 + 6 + sizeof(struct in6_addr) * 2 + 4 + 8 + 2];
	unsigned int off = 0, dsize = tmd5_ao_digest_size(key->algo);
	struct tmd5_mac_ctx mc;

	memset(input, 0, sizeof(input));
	input[off++] = 1;			/* counter */
	memcpy(input + off, "TCP-AO", 6);	/* label */
	off += 6;
	if (family == AF_INET6) {
		memcpy(input + off, saddr, 16);
		off += 16;
		memcpy(input + off, daddr, 16);
		off += 16;
	} else {
		memcpy(input + off, saddr, 4);
		off += 4;
		memcpy(input + off, daddr, 4);
		off += 4;
	}
	put_unaligned(sport, (__be16 *)(input + off)); off += 2;
	put_unaligned(dport, (__be16 *)(input + off)); off += 2;
	put_unaligned(sisn, (__be32 *)(input + off)); off += 4;
	put_unaligned(disn, (__be32 *)(input + off)); off += 4;
	put_unaligned(cpu_to_be16((u16)(dsize * 8)), (__be16 *)(input + off));
	off += 2;

	tmd5_mac_init(&mc, key->algo, key->key);
	tmd5_mac_update(&mc, input, off);
	tmd5_mac_final(&mc, tkey);
	tmd5_wipe(&mc, sizeof(mc));
}

static u32 tmd5_ao_compute_sne(u32 sne, u32 next_seq, u32 seq)
{
	if (before(seq, next_seq)) {
		if (seq > next_seq)
			sne--;
	} else {
		if (seq < next_seq)
			sne++;
	}
	return sne;
}

static void tmd5_ao_hash_pseudoheader(struct tmd5_mac_ctx *mc, int family,
				      const void *saddr, const void *daddr,
				      int nbytes)
{
	if (family == AF_INET6) {
		struct tmd5_pseudohdr6 ph;

		memset(&ph, 0, sizeof(ph));
		ph.saddr = *(const struct in6_addr *)saddr;
		ph.daddr = *(const struct in6_addr *)daddr;
		ph.len = cpu_to_be32((u32)nbytes);
		ph.nexthdr = IPPROTO_TCP;
		tmd5_mac_update(mc, (const u8 *)&ph, sizeof(ph));
	} else {
		struct tmd5_pseudohdr ph;

		ph.saddr = *(const __be32 *)saddr;
		ph.daddr = *(const __be32 *)daddr;
		ph.pad = 0;
		ph.protocol = IPPROTO_TCP;
		ph.len = cpu_to_be16((u16)nbytes);
		tmd5_mac_update(mc, (const u8 *)&ph, sizeof(ph));
	}
}

static void tmd5_ao_hash_header(struct tmd5_mac_ctx *mc,
				const struct tcphdr *th,
				bool exclude_options, int hash_offset, int hash_len)
{
	u8 hdr[60];
	int len;

	if (exclude_options) {
		len = sizeof(*th) + sizeof(struct tmd5_ao_hdr) + hash_len;
		memcpy(hdr, th, sizeof(*th));
		memcpy(hdr + sizeof(*th),
		       (const u8 *)th + hash_offset - sizeof(struct tmd5_ao_hdr),
		       sizeof(struct tmd5_ao_hdr));
		memset(hdr + sizeof(*th) + sizeof(struct tmd5_ao_hdr), 0, hash_len);
		((struct tcphdr *)hdr)->check = 0;
	} else {
		len = th->doff << 2;
		memcpy(hdr, th, len);
		((struct tcphdr *)hdr)->check = 0;
		memset(hdr + hash_offset, 0, hash_len);
	}
	tmd5_mac_update(mc, hdr, len);
}

static int tmd5_ao_hash_skb(u8 *out, const struct tmd5_key *key,
			    const u8 *tkey, int family,
			    const void *saddr, const void *daddr,
			    const struct sk_buff *skb, const struct tcphdr *th,
			    unsigned int thoff, int hash_offset, int tcp_len,
			    u32 sne)
{
	u8 hash_buf[TMD5_AO_DIGEST_MAX];
	unsigned int hlen = th->doff << 2;
	unsigned int off = thoff;
	struct tmd5_mac_ctx mc;
	__be32 sne_be = htonl(sne);
	int maclen = key->maclen;

	if (th->doff < 5 || off + hlen > skb->len)
		return -EINVAL;
	tmd5_mac_init(&mc, key->algo, tkey);
	tmd5_mac_update(&mc, (const u8 *)&sne_be, 4);
	tmd5_ao_hash_pseudoheader(&mc, family, saddr, daddr, tcp_len);
	tmd5_ao_hash_header(&mc, th,
			    !!(key->keyflags & TMD5_AO_KEYF_EXCLUDE_OPT),
			    hash_offset, maclen);
	if (tcp_len > (int)hlen &&
	    tmd5_mac_payload(&mc, skb, off + hlen, (unsigned int)tcp_len - hlen)) {
		tmd5_wipe(&mc, sizeof(mc));
		return -EFAULT;
	}
	tmd5_mac_final(&mc, hash_buf);
	memcpy(out, hash_buf, maclen);
	tmd5_wipe(&mc, sizeof(mc));
	return 0;
}

static void tmd5_ao_hash_hdr(u8 *out, const struct tmd5_key *key,
			     const u8 *tkey, int family,
			     const void *saddr, const void *daddr,
			     const struct tcphdr *th, int hash_offset, u32 sne)
{
	u8 hash_buf[TMD5_AO_DIGEST_MAX];
	struct tmd5_mac_ctx mc;
	__be32 sne_be = htonl(sne);

	tmd5_mac_init(&mc, key->algo, tkey);
	tmd5_mac_update(&mc, (const u8 *)&sne_be, 4);
	tmd5_ao_hash_pseudoheader(&mc, family, saddr, daddr, th->doff << 2);
	tmd5_ao_hash_header(&mc, th,
			    !!(key->keyflags & TMD5_AO_KEYF_EXCLUDE_OPT),
			    hash_offset, key->maclen);
	tmd5_mac_final(&mc, hash_buf);
	memcpy(out, hash_buf, key->maclen);
	tmd5_wipe(&mc, sizeof(mc));
}

/* ---------------------------------------------------------------------- */
/* Key table: IPv4/IPv6 x MD5/AO                                          */
/* ---------------------------------------------------------------------- */

static struct tmd5_key tmd5_keys[TMD5_MAX_KEYS];
static DEFINE_SPINLOCK(tmd5_key_lock);

static void tmd5_prefix_mask6(u8 plen, struct in6_addr *mask)
{
	u32 w[4] = { 0 };
	int i;

	for (i = 0; i < 4; i++) {
		int bits = (int)plen - i * 32;

		if (bits <= 0)
			break;
		w[i] = bits >= 32 ? 0xFFFFFFFFU : htonl(0xFFFFFFFFU << (32 - bits));
	}
	memcpy(mask, w, sizeof(*mask));
}

static bool tmd5_prefix6_match(const struct in6_addr *a,
			       const struct in6_addr *b,
			       const struct in6_addr *mask)
{
	int i;

	for (i = 0; i < 4; i++) {
		if ((a->s6_addr32[i] & mask->s6_addr32[i]) !=
		    (b->s6_addr32[i] & mask->s6_addr32[i]))
			return false;
	}
	return true;
}

/* Best-match lookup. keyid < 0 ignores the AO key id; otherwise it matches
 * key->sndid (TX) or key->rcvid (RX). */
static int tmd5_key_lookup(__be32 laddr, u16 lport, __be32 raddr,
			   int ao, int keyid, bool rx, struct tmd5_key *out)
{
	unsigned long flags;
	int i, best = -1, best_score = -1;

	spin_lock_irqsave(&tmd5_key_lock, flags);
	for (i = 0; i < TMD5_MAX_KEYS; i++) {
		struct tmd5_key *k = &tmd5_keys[i];
		int score;

		if (!k->used || k->family != AF_INET || k->ao != ao)
			continue;
		if (ao && keyid >= 0 &&
		    (rx ? k->rcvid : k->sndid) != (u8)keyid)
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

static int tmd5_key_lookup6(const struct in6_addr *laddr6, u16 lport,
			    const struct in6_addr *raddr6,
			    int ao, int keyid, bool rx, struct tmd5_key *out)
{
	unsigned long flags;
	int i, best = -1, best_score = -1;

	spin_lock_irqsave(&tmd5_key_lock, flags);
	for (i = 0; i < TMD5_MAX_KEYS; i++) {
		struct tmd5_key *k = &tmd5_keys[i];
		int score;

		if (!k->used || k->family != AF_INET6 || k->ao != ao)
			continue;
		if (ao && keyid >= 0 &&
		    (rx ? k->rcvid : k->sndid) != (u8)keyid)
			continue;
		if (k->laddr_set &&
		    memcmp(&k->laddr6, laddr6, sizeof(*laddr6)))
			continue;
		if (k->lport_set && k->lport != lport)
			continue;
		if (!tmd5_prefix6_match(raddr6, &k->raddr6, &k->mask6))
			continue;
		score = (k->laddr_set ? 4 : 0) + (k->lport_set ? 2 : 0) +
			(int)k->prefixlen6;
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

static int tmd5_key_for_sk(const struct sock *sk, int ao, struct tmd5_key *out)
{
	const struct inet_sock *inet;
	const struct ipv6_pinfo *np;

	if (!sk)
		return 0;
	inet = inet_sk(sk);
	if (sk->sk_family == AF_INET6) {
		np = inet6_sk(sk);
		if (!np)
			return 0;
		return tmd5_key_lookup6(&np->saddr, ntohs(inet->inet_sport),
					&sk->sk_v6_daddr, ao, -1, false, out);
	}
	if (sk->sk_family == AF_INET)
		return tmd5_key_lookup(inet->inet_saddr, ntohs(inet->inet_sport),
				       inet->inet_daddr, ao, -1, false, out);
	return 0;
}

static int tmd5_key_for_rsk(const struct request_sock *req, int ao,
			    struct tmd5_key *out)
{
	const struct inet_request_sock *ireq = inet_rsk(req);

	if (ireq->ireq_family == AF_INET6)
		return tmd5_key_lookup6(&ireq->ir_v6_loc_addr, ireq->ir_num,
					&ireq->ir_v6_rmt_addr, ao, -1, false, out);
	return tmd5_key_lookup(ireq->ir_loc_addr, ireq->ir_num,
			       ireq->ir_rmt_addr, ao, -1, false, out);
}

/* AO handshake ISN state: 5.10 tcp_sock has no rcv_isn/snt_isn/ao_info, so
 * the observed ISNs of each keyed connection are cached by 4/6-tuple. */
#define TMD5_MAX_AO_CONNS	64
struct tmd5_ao_conn {
	u8 used, family;
	u16 lport, rport;
	__be32 lisn, risn;
	u32 snd_sne, rcv_sne;
	u32 snd_basis, rcv_basis;
	__be32 laddr, raddr;
	struct in6_addr laddr6, raddr6;
};

static struct tmd5_ao_conn tmd5_ao_conns[TMD5_MAX_AO_CONNS];
static DEFINE_SPINLOCK(tmd5_ao_conn_lock);

static bool tmd5_ao_conn_match(const struct tmd5_ao_conn *c, int family,
			       const void *laddr, u16 lport,
			       const void *raddr, u16 rport)
{
	if (!c->used || c->family != family ||
	    c->lport != lport || c->rport != rport)
		return false;
	if (family == AF_INET6)
		return !memcmp(&c->laddr6, laddr, 16) &&
		       !memcmp(&c->raddr6, raddr, 16);
	return c->laddr == *(const __be32 *)laddr &&
	       c->raddr == *(const __be32 *)raddr;
}

static void tmd5_ao_conn_set(int family, const void *laddr, u16 lport,
			     const void *raddr, u16 rport,
			     __be32 lisn, __be32 risn, u32 snd_sne, u32 rcv_sne)
{
	unsigned long flags;
	int i, free_slot = -1;

	spin_lock_irqsave(&tmd5_ao_conn_lock, flags);
	for (i = 0; i < TMD5_MAX_AO_CONNS; i++) {
		struct tmd5_ao_conn *c = &tmd5_ao_conns[i];

		if (!tmd5_ao_conn_match(c, family, laddr, lport, raddr, rport)) {
			if (!c->used && free_slot < 0)
				free_slot = i;
			continue;
		}
		if (lisn)
			c->lisn = lisn;
		if (risn)
			c->risn = risn;
		c->snd_sne = snd_sne;
		c->rcv_sne = rcv_sne;
		spin_unlock_irqrestore(&tmd5_ao_conn_lock, flags);
		return;
	}
	if (free_slot >= 0) {
		struct tmd5_ao_conn *c = &tmd5_ao_conns[free_slot];

		memset(c, 0, sizeof(*c));
		c->used = 1;
		c->family = family;
		c->lport = lport;
		c->rport = rport;
		c->lisn = lisn;
		c->risn = risn;
		c->snd_sne = snd_sne;
		c->rcv_sne = rcv_sne;
		if (family == AF_INET6) {
			c->laddr6 = *(const struct in6_addr *)laddr;
			c->raddr6 = *(const struct in6_addr *)raddr;
		} else {
			c->laddr = *(const __be32 *)laddr;
			c->raddr = *(const __be32 *)raddr;
		}
	}
	spin_unlock_irqrestore(&tmd5_ao_conn_lock, flags);
}

static bool tmd5_ao_conn_get(int family, const void *laddr, u16 lport,
			     const void *raddr, u16 rport,
			     __be32 *lisn, __be32 *risn,
			     u32 *snd_sne, u32 *rcv_sne)
{
	unsigned long flags;
	int i;

	spin_lock_irqsave(&tmd5_ao_conn_lock, flags);
	for (i = 0; i < TMD5_MAX_AO_CONNS; i++) {
		struct tmd5_ao_conn *c = &tmd5_ao_conns[i];

		if (!tmd5_ao_conn_match(c, family, laddr, lport, raddr, rport))
			continue;
		*lisn = c->lisn;
		*risn = c->risn;
		*snd_sne = c->snd_sne;
		*rcv_sne = c->rcv_sne;
		spin_unlock_irqrestore(&tmd5_ao_conn_lock, flags);
		return true;
	}
	spin_unlock_irqrestore(&tmd5_ao_conn_lock, flags);
	return false;
}

/* ---------------------------------------------------------------------- */
/* Counters, hook table, trampoline infrastructure                        */
/* ---------------------------------------------------------------------- */

static atomic_long_t c_tx_signed, c_tx_nokey, c_tx_fail;
static atomic_long_t c_rx_ok, c_rx_bad, c_rx_missing, c_rx_unexpected;
static atomic_long_t c_rx_badhdr, c_rst_signed, c_ack_signed;
static atomic_long_t c_bpf_delegated, c_bpf_conflict;
static atomic_long_t c_digest_lookup_miss;
static atomic_long_t c_ao_ok, c_ao_bad, c_ao_missing, c_v6_signed;

enum tmd5_hooks {
	TMD5_H_EST = 0,
	TMD5_H_SYN,
	TMD5_H_SYNACK,
	TMD5_H_OPTS_WRITE,
	TMD5_H_SEND_CHECK,
	TMD5_H_SEND_SYNACK,
	TMD5_H_SEND_RESET,
	TMD5_H_SEND_ACK,
	TMD5_H_V6_SEND_CHECK,
	TMD5_H_V6_SEND_SYNACK,
	TMD5_H_V6_SEND_RESET,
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
MODULE_PARM_DESC(allow_patch, "1 = allow 'enable' to patch the 11 TCP entry points (default 0, inert module)");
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

/* ---------------------------------------------------------------------- */
/* TX digest: compute + write MD5/AO MAC into an already built skb        */
/* ---------------------------------------------------------------------- */

static int tmd5_sign_skb(u8 *loc, const struct tmd5_key *key, const u8 *tkey,
			 int family, const void *saddr, const void *daddr,
			 const struct sk_buff *skb, const struct tcphdr *th,
			 int hash_offset, int tcp_len, u32 sne)
{
	if (!key->ao) {
		u8 digest[TMD5_DIGEST_SIZE];
		unsigned int hlen = th->doff << 2;
		unsigned int off = (unsigned int)((const u8 *)th - skb->data);
		struct tmd5_ctx ctx;

		if (th->doff < 5 || off + hlen > skb->len)
			return -EINVAL;
		tmd5_init(&ctx);
		if (family == AF_INET6)
			tmd5_hash_headers6(&ctx, daddr, saddr, th, tcp_len);
		else
			tmd5_hash_headers(&ctx, *(const __be32 *)daddr,
					  *(const __be32 *)saddr, th, tcp_len);
		if (tcp_len > (int)hlen &&
		    tmd5_hash_payload(&ctx, skb, off + hlen,
				      (unsigned int)tcp_len - hlen))
			return -EFAULT;
		tmd5_hash_key(&ctx, key);
		tmd5_final(&ctx, digest);
		memcpy(loc, digest, TMD5_DIGEST_SIZE);
		return 0;
	}
	return tmd5_ao_hash_skb(loc, key, tkey, family, saddr, daddr,
				skb, th, (unsigned int)((const u8 *)th - skb->data),
				hash_offset, tcp_len, sne);
}

static void tmd5_digest_tx_common(struct sk_buff *skb, const struct sock *sk,
				  int family, const void *saddr,
				  const void *daddr)
{
	struct tcphdr *th = tcp_hdr(skb);
	const struct tmd5_ao_hdr *aoh = NULL;
	const u8 *md5_loc = NULL;
	struct tmd5_key key;
	u8 *loc;
	int maclen, ao, ret;
	u8 tkey[TMD5_AO_DIGEST_MAX] = { 0 };
	u32 sne = 0;

	if (th->doff < 5)
		return;
	if (tmd5_parse_auth_options(th, &md5_loc, &aoh))
		return;
	if (!md5_loc && !aoh)
		return;
	ao = aoh != NULL;
	maclen = ao ? (int)aoh->length - (int)sizeof(*aoh) :
		      TMD5_DIGEST_SIZE;
	loc = ao ? (u8 *)(aoh + 1) : (u8 *)md5_loc;
	if (maclen < 1 || maclen > TMD5_AO_DIGEST_MAX ||
	    (u8 *)loc + maclen > skb_tail_pointer(skb)) {
		atomic_long_inc(&c_tx_fail);
		return;
	}

	if (ao) {
		int keyid = aoh->keyid;

		if (family == AF_INET6)
			ret = tmd5_key_lookup6(saddr, ntohs(th->source), daddr,
					       1, keyid, false, &key);
		else
			ret = tmd5_key_lookup(*(const __be32 *)saddr,
					      ntohs(th->source),
					      *(const __be32 *)daddr,
					      1, keyid, false, &key);
	} else {
		if (family == AF_INET6)
			ret = tmd5_key_lookup6(saddr, ntohs(th->source), daddr,
					       0, -1, false, &key);
		else
			ret = tmd5_key_lookup(*(const __be32 *)saddr,
					      ntohs(th->source),
					      *(const __be32 *)daddr,
					      0, -1, false, &key);
	}
	if (!ret) {
		atomic_long_inc(&c_digest_lookup_miss);
		return;
	}
	if (ao && maclen != (int)key.maclen) {
		atomic_long_inc(&c_tx_fail);
		return;
	}

	if (ao) {
		__be32 lisn = 0, risn = 0;
		u32 snd_sne = 0, rcv_sne = 0;
		bool known;

		if (th->syn && !th->ack) {
			/* Client SYN: sisn = our ISN, disn = 0 (7.4). */
			lisn = th->seq;
			risn = 0;
			known = true;
		} else {
			known = tmd5_ao_conn_get(family, saddr, ntohs(th->source),
						 daddr, ntohs(th->dest),
						 &lisn, &risn, &snd_sne, &rcv_sne);
		}
		if (sk && sk_fullsock(sk) && !th->syn)
			snd_sne = tmd5_ao_compute_sne(snd_sne,
						      tcp_sk(sk)->snd_una,
						      ntohl(th->seq));
		tmd5_ao_kdf(&key, tkey, family, saddr, daddr,
			    th->source, th->dest, lisn, risn);
		sne = snd_sne;
		if (th->syn && !th->ack)
			tmd5_ao_conn_set(family, saddr, ntohs(th->source),
					 daddr, ntohs(th->dest),
					 lisn, risn, 0, 0);
		else if (known)
			tmd5_ao_conn_set(family, saddr, ntohs(th->source),
					 daddr, ntohs(th->dest),
					 0, 0, snd_sne, rcv_sne);
	}

	if (tmd5_sign_skb(loc, &key, tkey, family, saddr, daddr, skb, th,
			  ao ? (int)(loc - (u8 *)th) : 0,
			  (int)(skb->len - ((const u8 *)th - skb->data)), sne)) {
		atomic_long_inc(&c_tx_fail);
		return;
	}
	atomic_long_inc(&c_tx_signed);
	if (family == AF_INET6)
		atomic_long_inc(&c_v6_signed);
	if (ao)
		atomic_long_inc(&c_ao_ok);
}


/* ---------------------------------------------------------------------- */
/* 5.10 tcp_out_options replica (vendor net/ipv4/tcp_output.c layout)      */
/* ---------------------------------------------------------------------- */

#define TM_OPTION_SACK_ADVERTISE	(1 << 0)
#define TM_OPTION_TS			(1 << 1)
#define TM_OPTION_MD5			(1 << 2)
#define TM_OPTION_WSCALE		(1 << 3)
#define TM_OPTION_FAST_OPEN_COOKIE	(1 << 8)
#define TM_OPTION_AO			(1 << 11)

/* Builder -> writer -> digest handoff for the TCP-AO header fields.
 * Both builder and writer run with BH disabled in __tcp_transmit_skb. */
struct tmd5_ao_slot {
	u8 sndid;
	u8 rnext;
	u8 maclen;
};
static DEFINE_PER_CPU(struct tmd5_ao_slot, tmd5_ao_slot);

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

	if (tmd5_key_for_sk(sk, 0, &key)) {
		opts->options |= TM_OPTION_MD5;
		size += TCPOLEN_MD5SIG_ALIGNED;
		/* 7.4 __tcp_transmit_skb md5 block: no GSO for signed sockets */
		sk_nocaps_add(sk, NETIF_F_GSO_MASK);
	} else if (tmd5_key_for_sk(sk, 1, &key)) {
		struct tmd5_ao_slot *slot = this_cpu_ptr(&tmd5_ao_slot);

		opts->options |= TM_OPTION_AO;
		opts->hash_size = key.maclen;
		slot->sndid = key.sndid;
		slot->rnext = key.rcvid;
		slot->maclen = key.maclen;
		size += tmd5_ao_len_aligned(key.maclen);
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

	if (tmd5_key_for_sk(sk, 0, &key)) {
		timestamps = false;
		opts->options |= TM_OPTION_MD5;
		remaining -= TCPOLEN_MD5SIG_ALIGNED;
		sk_nocaps_add(sk, NETIF_F_GSO_MASK);
	} else {
		timestamps = READ_ONCE(sock_net(sk)->ipv4.sysctl_tcp_timestamps);
		if (tmd5_key_for_sk(sk, 1, &key)) {
			struct tmd5_ao_slot *slot = this_cpu_ptr(&tmd5_ao_slot);

			opts->options |= TM_OPTION_AO;
			opts->hash_size = key.maclen;
			slot->sndid = key.sndid;
			slot->rnext = key.rcvid;
			slot->maclen = key.maclen;
			remaining -= tmd5_ao_len_aligned(key.maclen);
			sk_nocaps_add(sk, NETIF_F_GSO_MASK);
		}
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

	if (tmd5_key_for_rsk(req, 0, &key)) {
		opts->options |= TM_OPTION_MD5;
		remaining -= TCPOLEN_MD5SIG_ALIGNED;

		/* We can't fit any SACK blocks in a packet with MD5 + TS. */
		if (synack_type != TCP_SYNACK_COOKIE)
			ireq->tstamp_ok &= !ireq->sack_ok;
	} else if (tmd5_key_for_rsk(req, 1, &key)) {
		struct tmd5_ao_slot *slot = this_cpu_ptr(&tmd5_ao_slot);

		opts->options |= TM_OPTION_AO;
		opts->hash_size = key.maclen;
		slot->sndid = key.sndid;
		slot->rnext = key.rcvid;
		slot->maclen = key.maclen;
		remaining -= tmd5_ao_len_aligned(key.maclen);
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

	if (unlikely(TM_OPTION_AO & options)) {
		struct tmd5_ao_slot *slot = this_cpu_ptr(&tmd5_ao_slot);
		u8 aolen = slot->maclen + sizeof(struct tmd5_ao_hdr);
		u8 *p;

		*ptr++ = htonl((TMD5_OPT_AO << 24) | (aolen << 16) |
			       (slot->sndid << 8) | slot->rnext);
		opts->hash_location = (__u8 *)ptr;
		p = (__u8 *)ptr;
		memset(p, 0, tmd5_ao_len_aligned(slot->maclen));
		ptr += tmd5_ao_len_aligned(slot->maclen) / 4;
	}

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
		tmd5_ao_conn_set(AF_INET, &ireq->ir_loc_addr, ireq->ir_num,
				 &ireq->ir_rmt_addr, ntohs(ireq->ir_rmt_port),
				 htonl(tcp_rsk(req)->snt_isn),
				 htonl(tcp_rsk(req)->rcv_isn), 0, 0);
		tmd5_digest_tx_common(skb, sk, AF_INET,
				      &ireq->ir_loc_addr, &ireq->ir_rmt_addr);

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
					  ip_hdr(skb)->saddr, 0, -1, false, &key);
	} else if (hash_location) {
		has_key = tmd5_key_lookup(ip_hdr(skb)->daddr,
						  ntohs(th->dest),
						  ip_hdr(skb)->saddr,
						  0, -1, false, &key);
		if (!has_key) {
			/* don't send rst if it can't find key */
			rcu_read_unlock();
			return;
		}
		if (tmd5_md5_verify_skb(hash_location, &key,
					ip_hdr(skb)->daddr, ip_hdr(skb)->saddr,
					skb, th)) {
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
			    ip_hdr(skb)->saddr, 0, -1, false, &mkey)) {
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
		if (!tmd5_key_for_sk(sk, 0, &k) &&
		    !tmd5_key_for_sk(sk, 1, &k)) {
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
		if (!tmd5_key_for_sk(sk, 0, &k) &&
		    !tmd5_key_for_sk(sk, 1, &k)) {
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
		if (!tmd5_key_for_rsk(req, 0, &k) &&
		    !tmd5_key_for_rsk(req, 1, &k)) {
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

		if (sk->sk_family == AF_INET6) {
			const struct ipv6_pinfo *np = inet6_sk(sk);

			if (np)
				tmd5_digest_tx_common(skb, sk, AF_INET6,
						      &np->saddr, &sk->sk_v6_daddr);
		} else {
			tmd5_digest_tx_common(skb, sk, AF_INET,
					      &inet->inet_saddr,
					      &inet->inet_daddr);
		}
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

/* ---- IPv6 send path wrappers (7.4 net/ipv6/tcp_ipv6.c) -------------- */

typedef void (*v6_check_fn)(struct sock *, struct sk_buff *);
typedef struct dst_entry *(*v6_route_req_t)(const struct sock *,
					    struct flowi6 *,
					    const struct request_sock *, u8);
typedef int (*ip6_xmit_fn)(const struct sock *, struct sk_buff *,
			   struct flowi6 *, __u32, struct ipv6_txoptions *,
			   int, u32);
typedef struct dst_entry *(*ip6_dst_lookup_flow_fn)(struct net *,
						    const struct sock *,
						    struct flowi6 *,
						    const struct in6_addr *);

static struct dst_entry *(*k_route_req6)(const struct sock *, struct flowi6 *,
					 const struct request_sock *, u8);
static ip6_xmit_fn k_ip6_xmit;
static ip6_dst_lookup_flow_fn k_ip6_dst_lookup_flow;

static void tmd5_wrap_v6_send_check(struct sock *sk, struct sk_buff *skb)
{
	v6_check_fn orig = (v6_check_fn)hooks[TMD5_H_V6_SEND_CHECK].orig_fn;

	if (READ_ONCE(tmd5_active) && sk && sk->sk_family == AF_INET6) {
		const struct ipv6_pinfo *np = inet6_sk(sk);

		if (np)
			tmd5_digest_tx_common(skb, sk, AF_INET6,
					      &np->saddr, &sk->sk_v6_daddr);
	}
	orig(sk, skb);
}

static int tmd5_v6_send_synack(const struct sock *sk, struct dst_entry *dst,
			       struct flowi *fl, struct request_sock *req,
			       struct tcp_fastopen_cookie *foc,
			       enum tcp_synack_type synack_type,
			       struct sk_buff *syn_skb)
{
	const struct inet_request_sock *ireq = inet_rsk(req);
	const struct ipv6_pinfo *np = inet6_sk(sk);
	struct ipv6_txoptions *opt;
	struct flowi6 *fl6 = &fl->u.ip6;
	struct sk_buff *skb;
	int err = -ENOMEM;
	u8 tclass;

	if (!dst && k_route_req6 &&
	    (dst = k_route_req6(sk, fl6, req, IPPROTO_TCP)) == NULL)
		goto done;

	skb = k_make_synack(sk, dst, req, foc, synack_type, syn_skb);
	if (!skb)
		goto done;

	tmd5_ao_conn_set(AF_INET6, &ireq->ir_v6_loc_addr, ireq->ir_num,
			 &ireq->ir_v6_rmt_addr, ntohs(ireq->ir_rmt_port),
			 htonl(tcp_rsk(req)->snt_isn),
			 htonl(tcp_rsk(req)->rcv_isn), 0, 0);
	tmd5_digest_tx_common(skb, sk, AF_INET6,
			      &ireq->ir_v6_loc_addr, &ireq->ir_v6_rmt_addr);

	__tcp_v6_send_check(skb, &ireq->ir_v6_loc_addr,
			    &ireq->ir_v6_rmt_addr);
	fl6->daddr = ireq->ir_v6_rmt_addr;
	if (np->repflow && ireq->pktopts)
		fl6->flowlabel = ip6_flowlabel(ipv6_hdr(ireq->pktopts));

	tclass = READ_ONCE(sock_net(sk)->ipv4.sysctl_tcp_reflect_tos) ?
			(tcp_rsk(req)->syn_tos & ~INET_ECN_MASK) |
			(np->tclass & INET_ECN_MASK) : np->tclass;
	if (!INET_ECN_is_capable(tclass) &&
	    tmd5_bpf_ca_needs_ecn((struct sock *)req))
		tclass |= INET_ECN_ECT_0;

	rcu_read_lock();
	opt = ireq->ipv6_opt;
	if (!opt)
		opt = rcu_dereference(np->opt);
	if (k_ip6_xmit)
		err = k_ip6_xmit(sk, skb, fl6, skb->mark ? : sk->sk_mark,
				 opt, tclass, sk->sk_priority);
	rcu_read_unlock();
	err = net_xmit_eval(err);
done:
	return err;
}

static int tmd5_wrap_v6_send_synack(const struct sock *sk, struct dst_entry *dst,
				    struct flowi *fl, struct request_sock *req,
				    struct tcp_fastopen_cookie *foc,
				    enum tcp_synack_type synack_type,
				    struct sk_buff *syn_skb)
{
	send_synack_fn orig = (send_synack_fn)hooks[TMD5_H_V6_SEND_SYNACK].orig_fn;

	if (!READ_ONCE(tmd5_active) || !k_ip6_xmit || !k_route_req6)
		return orig(sk, dst, fl, req, foc, synack_type, syn_skb);
	return tmd5_v6_send_synack(sk, dst, fl, req, foc, synack_type, syn_skb);
}

/* Ported tcp_v6_send_reset(): verifies an inbound MD5/AO MAC before
 * replying and signs the RST with the matching key (7.4 tcp_ao_prepare_reset
 * semantics: LISTEN -> sisn=th->seq, disn=0). */
static void tmd5_v6_send_reset(const struct sock *sk, struct sk_buff *skb)
{
	const struct tcphdr *th = tcp_hdr(skb);
	const struct ipv6hdr *ipv6h = ipv6_hdr(skb);
	const struct tmd5_ao_hdr *aoh = NULL;
	const u8 *md5_loc = NULL;
	struct {
		struct tcphdr th;
		__be32 opt[16];
	} rep;
	struct tmd5_key key;
	u8 tkey[TMD5_AO_DIGEST_MAX] = { 0 };
	u8 newhash[TMD5_AO_DIGEST_MAX];
	struct flowi6 fl6;
	struct sk_buff *buff;
	struct tcphdr *t1;
	struct net *net = sk ? sock_net(sk) : dev_net(skb_dst(skb)->dev);
	struct sock *ctl_sk = net->ipv6.tcp_sk;
	struct dst_entry *dst;
	unsigned int tot_len = sizeof(struct tcphdr);
	u32 seq = 0, ack_seq = 0, sne = 0;
	int ao = 0, has_key = 0, maclen = 0;
	u8 *hash_loc = NULL;

	if (th->rst)
		return;
	if (!sk && !ipv6_unicast_destination(skb))
		return;

	rcu_read_lock();
	if (tmd5_parse_auth_options(th, &md5_loc, &aoh)) {
		rcu_read_unlock();
		return;
	}
	ao = aoh != NULL;
	maclen = ao ? (int)aoh->length - 4 : TMD5_DIGEST_SIZE;
	if (ao) {
		int keyid = aoh->keyid;

		has_key = tmd5_key_lookup6(&ipv6h->daddr, ntohs(th->dest),
					   &ipv6h->saddr, 1, keyid, true, &key);
		if (has_key && maclen == (int)key.maclen) {
			__be32 lisn = 0, risn = 0;
			u32 ssne = 0, rsne = 0;

			tmd5_ao_conn_get(AF_INET6, &ipv6h->daddr, ntohs(th->dest),
					 &ipv6h->saddr, ntohs(th->source),
					 &lisn, &risn, &ssne, &rsne);
			if (!lisn)
				lisn = th->seq;
			tmd5_ao_kdf(&key, tkey, AF_INET6, &ipv6h->daddr,
				    &ipv6h->saddr, th->dest, th->source,
				    lisn, risn);
			if (tmd5_ao_hash_skb(newhash, &key, tkey, AF_INET6,
					     &ipv6h->saddr, &ipv6h->daddr,
					     skb, th,
					     (unsigned int)((const u8 *)th - skb->data),
					     (int)((u8 *)(aoh + 1) - (u8 *)th),
					     (int)(skb->len -
						   ((const u8 *)th - skb->data)),
					     sne) ||
			    tmd5_memneq((u8 *)(aoh + 1), newhash, maclen))
				has_key = 0;
		} else {
			has_key = 0;
		}
	} else if (md5_loc) {
		has_key = tmd5_key_lookup6(&ipv6h->daddr, ntohs(th->dest),
					   &ipv6h->saddr, 0, -1, false, &key);
		if (has_key) {
			struct tmd5_ctx ctx;
			struct tcphdr thcopy = *th;
			unsigned int hlen = th->doff << 2;
			unsigned int off = (unsigned int)((const u8 *)th - skb->data);
			unsigned int tcp_len = skb->len - off;

			tmd5_init(&ctx);
			tmd5_hash_headers6(&ctx, &ipv6h->daddr, &ipv6h->saddr,
					   &thcopy, (int)tcp_len);
			if (tcp_len > hlen &&
			    tmd5_hash_payload(&ctx, skb, off + hlen,
					      tcp_len - hlen))
				has_key = 0;
			else {
				tmd5_hash_key(&ctx, &key);
				tmd5_final(&ctx, newhash);
				if (tmd5_memneq(md5_loc, newhash,
						TMD5_DIGEST_SIZE))
					has_key = 0;
			}
		}
	} else {
		has_key = tmd5_key_lookup6(&ipv6h->daddr, ntohs(th->dest),
					   &ipv6h->saddr, 0, -1, false, &key);
	}
	rcu_read_unlock();
	if (!has_key)
		return;

	if (ao)
		tot_len += tmd5_ao_len_aligned(key.maclen);
	else
		tot_len += TCPOLEN_MD5SIG_ALIGNED;

	if (th->ack)
		seq = ntohl(th->ack_seq);
	else
		ack_seq = ntohl(th->seq) + th->syn + th->fin +
			  skb->len - (th->doff << 2);

	memset(&rep, 0, sizeof(rep));
	t1 = &rep.th;
	t1->dest = th->source;
	t1->source = th->dest;
	t1->doff = tot_len / 4;
	t1->seq = htonl(seq);
	t1->ack_seq = htonl(ack_seq);
	t1->ack = !th->ack;
	t1->rst = 1;

	if (ao) {
		u8 aolen = key.maclen + sizeof(struct tmd5_ao_hdr);
		u8 *p = (u8 *)&rep.opt[0];

		*((__be32 *)p) = htonl((TMD5_OPT_AO << 24) | (aolen << 16) |
				       (key.sndid << 8) | key.rcvid);
		hash_loc = p + 4;
		memset(hash_loc, 0, tmd5_ao_len_aligned(key.maclen));
		tmd5_ao_hash_hdr(hash_loc, &key, tkey, AF_INET6,
				 &ipv6h->daddr, &ipv6h->saddr,
				 t1, (int)(hash_loc - (u8 *)t1), 0);
		atomic_long_inc(&c_rst_signed);
	} else {
		rep.opt[0] = htonl((TCPOPT_NOP << 24) | (TCPOPT_NOP << 16) |
				   (TCPOPT_MD5SIG << 8) | TCPOLEN_MD5SIG);
		tmd5_hash_hdr6((u8 *)&rep.opt[1], &key,
			       &ipv6h->daddr, &ipv6h->saddr, t1);
		atomic_long_inc(&c_rst_signed);
	}

	buff = alloc_skb(MAX_HEADER + sizeof(struct ipv6hdr) + tot_len,
			 GFP_ATOMIC);
	if (!buff)
		return;
	skb_reserve(buff, MAX_HEADER + sizeof(struct ipv6hdr) + tot_len);
	t1 = skb_push(buff, tot_len);
	skb_reset_transport_header(buff);
	memcpy(t1, &rep.th, tot_len);

	memset(&fl6, 0, sizeof(fl6));
	fl6.daddr = ipv6h->saddr;
	fl6.saddr = ipv6h->daddr;
	buff->ip_summed = CHECKSUM_PARTIAL;
	buff->csum = 0;
	__tcp_v6_send_check(buff, &fl6.saddr, &fl6.daddr);
	fl6.flowi6_proto = IPPROTO_TCP;
	fl6.fl6_dport = t1->dest;
	fl6.fl6_sport = t1->source;
	fl6.flowi6_uid = sock_net_uid(net, sk && sk_fullsock(sk) ? sk : NULL);
	if (sk)
		fl6.flowi6_mark = sk->sk_mark;
	if (k_ip6_dst_lookup_flow) {
		dst = k_ip6_dst_lookup_flow(sock_net(ctl_sk), ctl_sk, &fl6, NULL);
		if (!IS_ERR(dst)) {
			skb_dst_set(buff, dst);
			if (k_ip6_xmit)
				k_ip6_xmit(ctl_sk, buff, &fl6, fl6.flowi6_mark,
					   NULL, 0, 0);
			TCP_INC_STATS(net, TCP_MIB_OUTSEGS);
			TCP_INC_STATS(net, TCP_MIB_OUTRSTS);
			return;
		}
	}
	kfree_skb(buff);
}

static void tmd5_wrap_v6_send_reset(const struct sock *sk, struct sk_buff *skb)
{
	send_reset_fn orig = (send_reset_fn)hooks[TMD5_H_V6_SEND_RESET].orig_fn;

	if (!READ_ONCE(tmd5_active) || !k_ip6_xmit || !k_ip6_dst_lookup_flow) {
		orig(sk, skb);
		return;
	}
	tmd5_v6_send_reset(sk, skb);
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
	"tcp_v6_send_check",
	"tcp_v6_send_synack",
	"tcp_v6_send_reset",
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
	(void *)tmd5_wrap_v6_send_check,
	(void *)tmd5_wrap_v6_send_synack,
	(void *)tmd5_wrap_v6_send_reset,
};

/* ---------------------------------------------------------------------- */
/* RX verify hook (netfilter NF_INET_LOCAL_IN) — 7.4 tcp_inbound_hash()    */
/* ---------------------------------------------------------------------- */

/* ---------------------------------------------------------------------- */
/* RX verify hook (NF_INET_LOCAL_IN) — 7.4 tcp_inbound_hash(), v4 + v6    */
/* ---------------------------------------------------------------------- */

static struct nf_hook_ops tmd5_nf_ops4 = {
	.pf = NFPROTO_IPV4,
	.hooknum = NF_INET_LOCAL_IN,
	.priority = NF_IP_PRI_FIRST,
};

static struct nf_hook_ops tmd5_nf_ops6 = {
	.pf = NFPROTO_IPV6,
	.hooknum = NF_INET_LOCAL_IN,
	.priority = NF_IP6_PRI_FIRST,
};

/* Verify one TCP segment. ipoff/thoff are offsets into skb->data, th points
 * to the copied TCP header (at least th->doff*4 bytes in hdrbuf). */
static unsigned int tmd5_verify_in(int family, struct sk_buff *skb,
				   unsigned int thoff,
				   const struct tcphdr *th,
				   const void *saddr, const void *daddr,
				   int tcp_len)
{
	const struct tmd5_ao_hdr *aoh = NULL;
	const u8 *md5_loc = NULL;
	struct tmd5_key key;
	u8 tkey[TMD5_AO_DIGEST_MAX] = { 0 };
	u8 newhash[TMD5_AO_DIGEST_MAX];
	unsigned int hlen = th->doff << 2;
	int ao, maclen, has_key, ret;
	u32 sne = 0;

	if (tmd5_parse_auth_options(th, &md5_loc, &aoh)) {
		atomic_long_inc(&c_rx_badhdr);
		return NF_DROP;
	}
	ao = aoh != NULL;
	maclen = ao ? (int)aoh->length - 4 : TMD5_DIGEST_SIZE;
	if (ao && (maclen < 1 || maclen > TMD5_AO_DIGEST_MAX))
		return NF_DROP;

	if (family == AF_INET6)
		has_key = tmd5_key_lookup6(daddr, ntohs(th->dest), saddr,
					   ao, ao ? (int)aoh->keyid : -1,
					   true, &key);
	else
		has_key = tmd5_key_lookup(*(const __be32 *)daddr,
					  ntohs(th->dest),
					  *(const __be32 *)saddr,
					  ao, ao ? (int)aoh->keyid : -1,
					  true, &key);

	if (!md5_loc && !aoh) {
		bool ao_key = false;

		if (family == AF_INET6)
			ao_key = tmd5_key_lookup6(daddr, ntohs(th->dest), saddr,
						  1, -1, true, &key);
		else
			ao_key = tmd5_key_lookup(*(const __be32 *)daddr,
						 ntohs(th->dest),
						 *(const __be32 *)saddr,
						 1, -1, true, &key);
		if (has_key || ao_key) {
			if (ao_key)
				atomic_long_inc(&c_ao_missing);
			atomic_long_inc(&c_rx_missing);
			return NF_DROP;
		}
		return NF_ACCEPT;
	}
	if (!has_key || (ao && maclen != (int)key.maclen)) {
		if (ao)
			atomic_long_inc(&c_ao_missing);
		atomic_long_inc(&c_rx_unexpected);
		return NF_DROP;
	}
	if (tcp_len < (int)hlen) {
		atomic_long_inc(&c_rx_badhdr);
		return NF_DROP;
	}

	if (ao) {
		__be32 lisn = 0, risn = 0;
		u32 ssne = 0, rsne = 0;
		bool known;

		if (th->syn && !th->ack) {
			/* Inbound SYN: peer ISN is the KDF sisn, disn = 0. */
			risn = th->seq;
			lisn = 0;
			known = true;
		} else if (th->syn && th->ack) {
			/* Inbound SYN-ACK: ack_seq-1 is our ISN, th->seq peer ISN. */
			lisn = htonl(ntohl(th->ack_seq) - 1);
			risn = th->seq;
			known = true;
		} else {
			known = tmd5_ao_conn_get(family, daddr, ntohs(th->dest),
						 saddr, ntohs(th->source),
						 &lisn, &risn, &ssne, &rsne);
			if (known)
				sne = rsne;
		}
		/* KDF in the receive direction: source=peer, dest=local,
		 * sisn=peer ISN, disn=our ISN. */
		tmd5_ao_kdf(&key, tkey, family, saddr, daddr,
			    th->source, th->dest, risn, lisn);
		if (known)
			tmd5_ao_conn_set(family, daddr, ntohs(th->dest),
					 saddr, ntohs(th->source),
					 lisn, risn, ssne, rsne);

		ret = tmd5_ao_hash_skb(newhash, &key, tkey, family,
				       saddr, daddr, skb, th, thoff,
				       (int)((const u8 *)(aoh + 1) - (const u8 *)th),
				       tcp_len, sne);
	} else {
		struct tmd5_ctx ctx;
		struct tcphdr thcopy = *th;
		unsigned int off = thoff;

		tmd5_init(&ctx);
		if (family == AF_INET6)
			tmd5_hash_headers6(&ctx, daddr, saddr, &thcopy, tcp_len);
		else
			tmd5_hash_headers(&ctx, *(const __be32 *)daddr,
					  *(const __be32 *)saddr, &thcopy,
					  tcp_len);
		ret = tmd5_hash_payload(&ctx, skb, off + hlen,
					(unsigned int)tcp_len - hlen);
		if (!ret) {
			tmd5_hash_key(&ctx, &key);
			tmd5_final(&ctx, newhash);
		}
	}
	if (ret || tmd5_memneq(ao ? (const u8 *)(aoh + 1) : md5_loc,
			       newhash, (size_t)maclen)) {
		if (ao)
			atomic_long_inc(&c_ao_bad);
		atomic_long_inc(&c_rx_bad);
		return NF_DROP;
	}
	if (ao)
		atomic_long_inc(&c_ao_ok);
	atomic_long_inc(&c_rx_ok);
	return NF_ACCEPT;
}

static unsigned int tmd5_nf_hook(void *priv, struct sk_buff *skb,
				 const struct nf_hook_state *state)
{
	struct iphdr _iph, *iph;
	struct tcphdr _th, *th;
	u8 hdrbuf[60];
	unsigned int ipoff, thoff, tcp_len;

	(void)priv;
	(void)state;
	ipoff = (unsigned int)(skb_network_header(skb) - skb->data);
	iph = skb_header_pointer(skb, (int)ipoff, sizeof(_iph), &_iph);
	if (!iph || iph->protocol != IPPROTO_TCP)
		return NF_ACCEPT;
	if (iph->ihl < 5 ||
	    ntohs(iph->tot_len) < iph->ihl * 4 + sizeof(struct tcphdr))
		return NF_ACCEPT;
	thoff = ipoff + iph->ihl * 4;
	th = skb_header_pointer(skb, (int)thoff, sizeof(_th), &_th);
	if (!th)
		return NF_ACCEPT;
	if (th->doff < 5 || th->doff * 4 > 60 ||
	    th->doff * 4 > (int)(skb->len - thoff))
		return NF_ACCEPT;
	if (skb_copy_bits(skb, (int)thoff, hdrbuf, th->doff * 4))
		return NF_ACCEPT;
	tcp_len = ntohs(iph->tot_len) - iph->ihl * 4;
	return tmd5_verify_in(AF_INET, skb, thoff, (struct tcphdr *)hdrbuf,
			      &iph->saddr, &iph->daddr, (int)tcp_len);
}

static unsigned int tmd5_nf_hook6(void *priv, struct sk_buff *skb,
				  const struct nf_hook_state *state)
{
	struct ipv6hdr _ip6h, *ip6h;
	struct tcphdr _th, *th;
	u8 hdrbuf[60];
	unsigned int ipoff, thoff, tcp_len;
	int nexthdr;

	(void)priv;
	(void)state;
	ipoff = (unsigned int)(skb_network_header(skb) - skb->data);
	ip6h = skb_header_pointer(skb, (int)ipoff, sizeof(_ip6h), &_ip6h);
	if (!ip6h)
		return NF_ACCEPT;
	nexthdr = ip6h->nexthdr;
	thoff = ipoff + sizeof(struct ipv6hdr);
	/* Walk extension headers (RFC 2460) to reach TCP. */
	while (nexthdr != IPPROTO_TCP) {
		struct {
			u8 nexthdr;
			u8 hdrlen;
		} ext;
		unsigned int len;

		if (!nf_ip6_ext_hdr(nexthdr))
			return NF_ACCEPT;
		if (nexthdr == IPPROTO_FRAGMENT)
			return NF_ACCEPT;
		if (skb_copy_bits(skb, (int)thoff, &ext, sizeof(ext)))
			return NF_ACCEPT;
		len = ((unsigned int)ext.hdrlen + 1) * 8;
		if (!len || thoff + len > skb->len)
			return NF_ACCEPT;
		nexthdr = ext.nexthdr;
		thoff += len;
	}
	th = skb_header_pointer(skb, (int)thoff, sizeof(_th), &_th);
	if (!th)
		return NF_ACCEPT;
	if (th->doff < 5 || th->doff * 4 > 60 ||
	    th->doff * 4 > (int)(skb->len - thoff))
		return NF_ACCEPT;
	if (skb_copy_bits(skb, (int)thoff, hdrbuf, th->doff * 4))
		return NF_ACCEPT;
	tcp_len = skb->len - thoff;
	return tmd5_verify_in(AF_INET6, skb, thoff, (struct tcphdr *)hdrbuf,
			      &ip6h->saddr, &ip6h->daddr, (int)tcp_len);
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
	    !k_route_req || !k_make_synack || !k_build_send_pkt || !k_send_reply ||
	    !k_route_req6 || !k_ip6_xmit || !k_ip6_dst_lookup_flow)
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
	tmd5_nf_ops4.hook = tmd5_nf_hook;
	rc = k_nf_reg((struct net *)k_init_net, &tmd5_nf_ops4);
	if (rc)
		goto out_unpatch;
	tmd5_nf_ops6.hook = tmd5_nf_hook6;
	rc = k_nf_reg((struct net *)k_init_net, &tmd5_nf_ops6);
	if (rc)
		goto out_unreg4;
	WRITE_ONCE(tmd5_active, 1);
	mutex_unlock(&tmd5_mutex);
	pr_info("tcp_md5: enabled (11 hooks patched, IPv4+IPv6 LOCAL_IN verify registered)\n");
	return 0;
out_unreg4:
	k_nf_unreg((struct net *)k_init_net, &tmd5_nf_ops4);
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
	if (k_nf_unreg && k_init_net) {
		k_nf_unreg((struct net *)k_init_net, &tmd5_nf_ops6);
		k_nf_unreg((struct net *)k_init_net, &tmd5_nf_ops4);
	}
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

static void sb_ip6(const struct in6_addr *a)
{
	int i;

	for (i = 0; i < 16; i += 2) {
		if (i)
			sb_c(':');
		sb_h((a->s6_addr[i] << 8) | a->s6_addr[i + 1]);
	}
}

static int tmd5_parse_ipv6(const char *s, struct in6_addr *addr, u8 *prefix)
{
	u16 w[8];
	const char *q = s;
	int i = 0, compress = -1;

	*prefix = 128;
	memset(w, 0, sizeof(w));
	while (*q && *q != '/') {
		unsigned int v = 0;
		int digits = 0;

		if (*q == ':') {
			if (q[1] != ':' || compress >= 0)
				return -EINVAL;
			compress = i;
			q += 2;
			if (!*q || *q == '/')
				break;
			continue;
		}
		while (*q && *q != ':' && *q != '/') {
			int h;

			if (*q >= '0' && *q <= '9') h = *q - '0';
			else if (*q >= 'a' && *q <= 'f') h = *q - 'a' + 10;
			else if (*q >= 'A' && *q <= 'F') h = *q - 'A' + 10;
			else return -EINVAL;
			v = (v << 4) | (unsigned int)h;
			if (v > 0xffff)
				return -EINVAL;
			q++;
			digits++;
		}
		if (!digits || i >= 8)
			return -EINVAL;
		w[i++] = (u16)v;
		if (*q == ':') {
			if (q[1] == ':')
				continue;
			q++;
			if (!*q || *q == '/')
				return -EINVAL;
		}
	}
	if (compress >= 0) {
		int tail = i - compress, k;

		if (tail >= 8)
			return -EINVAL;
		for (k = i - 1; k >= compress; k--)
			w[k + 8 - i] = w[k];
		for (k = compress; k < 8 - tail; k++)
			w[k] = 0;
	} else if (i != 8) {
		return -EINVAL;
	}
	if (*q == '/') {
		int pv = 0, digits = 0;

		q++;
		while (*q >= '0' && *q <= '9') {
			pv = pv * 10 + (*q - '0');
			if (pv > 128)
				return -EINVAL;
			q++;
			digits++;
		}
		if (!digits)
			return -EINVAL;
		*prefix = (u8)pv;
	}
	if (*q)
		return -EINVAL;
	for (i = 0; i < 8; i++)
		addr->s6_addr16[i] = htons(w[i]);
	return 0;
}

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

/* selector forms:
 *   [ao] add <lport|*> [<laddr>] <raddr>[/<prefix>] [md5:]<key>
 *   ao   add <lport|*> [<laddr>] <raddr>[/<prefix>] <algo> <sndid> <rcvid> <maclen> <key>
 *   [ao] del <lport|*> [<laddr>] <raddr>[/<prefix>]
 */
static int tmd5_key_cmd(char **tok, int ntok, bool is_add, int ao, int family)
{
	u16 lport = 0;
	u8 laddr_set = 0, lport_set = 0, prefix = family == AF_INET6 ? 128 : 32;
	u8 key[TMD5_AO_MAXKEYLEN], keylen = 0;
	u8 algo = TMD5_AO_ALGO_HMAC_SHA1, maclen = TMD5_AO_MACLEN_DEFAULT;
	u8 sndid = 0, rcvid = 0, keyflags = 0;
	__be32 laddr = 0, raddr = 0, mask;
	struct in6_addr laddr6 = {}, raddr6 = {}, mask6;
	int i, rc, raddr_idx, opt_idx;

	if (ao && family != AF_INET6 && !is_add)
		return -EINVAL;
	{
		struct in6_addr tmp6;
		__be32 tmp4;
		u8 pfx;

		if (family == AF_INET6)
			raddr_idx = (ntok > 3 &&
				     !tmd5_parse_ipv6(tok[3], &tmp6, &pfx)) ? 3 : 2;
		else
			raddr_idx = (ntok > 3 &&
				     !tmd5_parse_ipv4(tok[3], &tmp4, &pfx)) ? 3 : 2;
	}
	if (strcmp(tok[1], "*") != 0) {
		rc = tmd5_parse_u16(tok[1], &lport);
		if (rc)
			return rc;
		lport_set = 1;
	}
	if (raddr_idx == 3) {
		if (family == AF_INET6) {
			rc = tmd5_parse_ipv6(tok[2], &laddr6, &prefix);
			if (rc || prefix != 128)
				return -EINVAL;
		} else {
			rc = tmd5_parse_ipv4(tok[2], &laddr, &prefix);
			if (rc || prefix != 32)
				return -EINVAL;
		}
		laddr_set = 1;
		prefix = family == AF_INET6 ? 128 : 32;
	}
	if (family == AF_INET6) {
		rc = tmd5_parse_ipv6(tok[raddr_idx], &raddr6, &prefix);
		if (rc)
			return rc;
		tmd5_prefix_mask6(prefix, &mask6);
	} else {
		rc = tmd5_parse_ipv4(tok[raddr_idx], &raddr, &prefix);
		if (rc)
			return rc;
		mask = tmd5_prefix_mask(prefix);
	}
	if (is_add) {
		opt_idx = raddr_idx + 1;
		if (ao) {
			unsigned long v;

			if (ntok != opt_idx + 5)
				return -EINVAL;
			if (kstrtoul(tok[opt_idx], 0, &v) || v < 1 || v > 3)
				return -EINVAL;
			algo = (u8)v;
			if (kstrtoul(tok[opt_idx + 1], 0, &v) || v > 255)
				return -EINVAL;
			sndid = (u8)v;
			if (kstrtoul(tok[opt_idx + 2], 0, &v) || v > 255)
				return -EINVAL;
			rcvid = (u8)v;
			if (kstrtoul(tok[opt_idx + 3], 0, &v) ||
			    v < 1 || v > tmd5_ao_digest_size(algo))
				return -EINVAL;
			maclen = (u8)v;
			opt_idx += 4;
		}
		rc = tmd5_parse_key(tok[opt_idx], key, &keylen);
		if (rc || !keylen || keylen > TMD5_AO_MAXKEYLEN)
			return rc ? : -EINVAL;
		if (ao && algo == TMD5_AO_ALGO_CMAC_AES128 && keylen != 16)
			return -EINVAL;
	}

	spin_lock_irq(&tmd5_key_lock);
	if (!is_add) {
		for (i = 0; i < TMD5_MAX_KEYS; i++) {
			struct tmd5_key *k = &tmd5_keys[i];

			if (!k->used || k->ao != ao || k->family != family)
				continue;
			if (k->lport_set != lport_set ||
			    (lport_set && k->lport != lport))
				continue;
			if (k->laddr_set != laddr_set)
				continue;
			if (family == AF_INET6) {
				if (laddr_set &&
				    memcmp(&k->laddr6, &laddr6, 16))
					continue;
				if (k->raddr6.s6_addr32[0] != raddr6.s6_addr32[0] ||
				    k->raddr6.s6_addr32[1] != raddr6.s6_addr32[1] ||
				    k->raddr6.s6_addr32[2] != raddr6.s6_addr32[2] ||
				    k->raddr6.s6_addr32[3] != raddr6.s6_addr32[3] ||
				    k->prefixlen6 != prefix)
					continue;
			} else {
				if (laddr_set && k->laddr != laddr)
					continue;
				if (k->raddr != raddr || k->prefixlen != prefix)
					continue;
			}
			k->used = 0;
			tmd5_wipe(k, sizeof(*k));
		}
		spin_unlock_irq(&tmd5_key_lock);
		return 0;
	}
	/* Replace an identical selector (including family and ao). */
	for (i = 0; i < TMD5_MAX_KEYS; i++) {
		struct tmd5_key *k = &tmd5_keys[i];

		if (!k->used || k->ao != ao || k->family != family)
			continue;
		if (k->lport_set != lport_set ||
		    (lport_set && k->lport != lport) ||
		    k->laddr_set != laddr_set)
			continue;
		if (family == AF_INET6) {
			if (laddr_set && memcmp(&k->laddr6, &laddr6, 16))
				continue;
			if (memcmp(&k->raddr6, &raddr6, 16) ||
			    k->prefixlen6 != prefix)
				continue;
		} else {
			if (laddr_set && k->laddr != laddr)
				continue;
			if (k->raddr != raddr || k->prefixlen != prefix)
				continue;
		}
		tmd5_wipe(k->key, sizeof(k->key));
		k->keylen = keylen;
		k->algo = algo;
		k->maclen = maclen;
		k->sndid = sndid;
		k->rcvid = rcvid;
		k->keyflags = keyflags;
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
		k->family = family;
		k->ao = ao;
		k->laddr_set = laddr_set;
		k->lport_set = lport_set;
		k->prefixlen = prefix;
		k->prefixlen6 = prefix;
		k->laddr = laddr;
		k->raddr = raddr;
		k->mask = mask;
		k->laddr6 = laddr6;
		k->raddr6 = raddr6;
		k->mask6 = mask6;
		k->lport = lport;
		k->keylen = keylen;
		k->algo = algo;
		k->maclen = maclen;
		k->sndid = sndid;
		k->rcvid = rcvid;
		k->keyflags = keyflags;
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
	sb_s(" ao_ok="); sb_d(atomic_long_read(&c_ao_ok));
	sb_s(" ao_bad="); sb_d(atomic_long_read(&c_ao_bad));
	sb_s(" ao_missing="); sb_d(atomic_long_read(&c_ao_missing));
	sb_s(" v6_signed="); sb_d(atomic_long_read(&c_v6_signed));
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
		sb_s("key family="); sb_s(k->family == AF_INET6 ? "v6" : "v4");
		sb_s(" auth="); sb_s(k->ao ? "ao" : "md5");
		if (k->ao) {
			sb_s(" algo="); sb_d(k->algo);
			sb_s(" sndid="); sb_d(k->sndid);
			sb_s(" rcvid="); sb_d(k->rcvid);
			sb_s(" maclen="); sb_d(k->maclen);
		}
		sb_s(" lport=");
		if (k->lport_set)
			sb_d(k->lport);
		else
			sb_c('*');
		sb_s(" laddr=");
		if (!k->laddr_set)
			sb_c('*');
		else if (k->family == AF_INET6)
			sb_ip6(&k->laddr6);
		else
			sb_ip(k->laddr);
		sb_s(" raddr=");
		if (k->family == AF_INET6) {
			sb_ip6(&k->raddr6);
			sb_s("/"); sb_d(k->prefixlen6);
		} else {
			sb_ip(k->raddr);
			sb_s("/"); sb_d(k->prefixlen);
		}
		sb_s(" keylen="); sb_d(k->keylen);
		sb_s(" key="); sb_keyhex(k->key, k->keylen);
		sb_c('\n');
	}
	spin_unlock_irqrestore(&tmd5_key_lock, flags);
	sb_s("cmds: enable | disable | add <lport|*> [<laddr>] <raddr>[/<prefix>] <key|hex:..> | ao add <lport|*> [<laddr>] <raddr>[/<prefix6>] <algo> <sndid> <rcvid> <maclen> <key> | del | ao del | flush | 0\n");
	mutex_unlock(&tmd5_mutex);
	if (!k_srb)
		return -EIO;
	return k_srb(buf, len, off, tmd5_buf, (size_t)(tmd5_p - tmd5_buf));
}

static ssize_t tmd5_write(struct file *f, const char __user *ubuf, size_t len,
			  loff_t *pp)
{
	char tmp[384];
	char *tok[14];
	int ntok = 0, rc = 0, i, ao = 0, family = AF_INET, idx = 0;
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
	while (ntok < 14) {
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
	if (!strcmp(tok[0], "ao")) {
		ao = 1;
		idx = 1;
	}
	if (idx >= ntok)
		return -EINVAL;

	if (!ao && !strcmp(tok[idx], "enable")) {
		rc = tmd5_enable();
	} else if (!ao && !strcmp(tok[idx], "disable")) {
		tmd5_disable();
	} else if (!strcmp(tok[idx], "add") || !strcmp(tok[idx], "del")) {
		bool is_add = !strcmp(tok[idx], "add");

		if (ntok >= idx + 3 && !strcmp(tok[idx + 1], "v6")) {
			family = AF_INET6;
			idx++;
		}
		rc = tmd5_key_cmd(tok + idx, ntok - idx, is_add, ao, family);
	} else if (!ao && !strcmp(tok[idx], "flush")) {
		spin_lock_irq(&tmd5_key_lock);
		for (i = 0; i < TMD5_MAX_KEYS; i++) {
			if (tmd5_keys[i].used)
				tmd5_wipe(&tmd5_keys[i], sizeof(tmd5_keys[i]));
		}
		spin_unlock_irq(&tmd5_key_lock);
		spin_lock_irq(&tmd5_ao_conn_lock);
		memset(tmd5_ao_conns, 0, sizeof(tmd5_ao_conns));
		spin_unlock_irq(&tmd5_ao_conn_lock);
	} else if (!ao && !strcmp(tok[idx], "0")) {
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
		atomic_long_set(&c_ao_ok, 0);
		atomic_long_set(&c_ao_bad, 0);
		atomic_long_set(&c_ao_missing, 0);
		atomic_long_set(&c_v6_signed, 0);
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
	k_route_req6 = (v6_route_req_t)kln("inet6_csk_route_req");
	k_ip6_xmit = (ip6_xmit_fn)kln("ip6_xmit");
	k_ip6_dst_lookup_flow = (ip6_dst_lookup_flow_fn)kln("ip6_dst_lookup_flow");
	if (pcreate && k_srb)
		tmd5_pde = pcreate("tcp_md5", 0600, NULL, &tmd5_pops);
	pr_err("tcp_md5: ready proc=%d allow_patch=%d patch=%px nf=%px v6=%px/%px\n",
	       tmd5_pde != NULL, allow_patch, (void *)k_patch_text,
	       (void *)k_nf_reg, (void *)k_route_req6, (void *)k_ip6_xmit);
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
MODULE_DESCRIPTION("F-009 TCP MD5SIG (RFC 2385) + TCP-AO (RFC 5925/5926) backport for IPv4/IPv6");
MODULE_AUTHOR("h2");
