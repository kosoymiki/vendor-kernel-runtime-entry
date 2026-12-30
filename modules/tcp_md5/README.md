# tcp_md5 — own RFC 2385 TCP MD5SIG + RFC 5925/5926 TCP-AO (7.4 backport for IPv4+IPv6)

> 🚧 **Active development** — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

| field | value |
|---|---|
| module | `tcp_md5` |
| version | `1.1.0` |
| status | deep entry |
| artifact sha256 | `901c4835e920a52e717e8851d3fe2c816845063324382b943c02a8d13e748256` |
| gate | `tests/qemu_tcp_md5_gate.sh + tests/device_deep_test.sh tcp_md5` |
| track | [`docs/BACKPORT-7.4.md`](../../docs/BACKPORT-7.4.md) |

## What it does

The vendor 5.10 kernel is built with `CONFIG_TCP_MD5SIG=n`, so it has no TCP MD5
signature path at all. This module is that path, ported from the newest 7.4
sources and implemented entirely in the module:

- **MD5 core** (`lib/crypto/md5.c` port): `md5_ctx`, init/update/final.
- **Option builders** (MD5 branches of `tcp_syn_options`, `tcp_synack_options`,
  `tcp_established_options`, `tcp_options_write`): the 18-byte MD5 option is
  emitted first; timestamps are disabled on SYN; SYN-ACK keeps
  `tstamp_ok &= !sack_ok`; SACK space is accounted around it.
- **Hashing**: IPv4 pseudo header + 20-byte TCP header with `check = 0` +
  payload + the raw key bytes (7.4 does not hash a key-length prefix).
- **Reply signing**: `tcp_v4_send_check` (digest), a ported
  `tcp_v4_send_synack`, `tcp_v4_send_reset` and `tcp_v4_send_ack`.
- **Inbound verification** in a netfilter `NF_INET_LOCAL_IN` hook with the 7.4
  drop rules: malformed auth header, keyed socket without MD5, MD5 without a
  key, digest mismatch → drop (counted in `rx_bad`, `rx_missing`,
  `rx_unexpected`).
- Signed sockets are marked `sk_nocaps_add(sk, NETIF_F_GSO_MASK)`.

Eleven kernel functions are intercepted through stop_machine prologue
trampolines (`aarch64_insn_patch_text` → SMP-safe, `allow_smp=1` needed on
multi-CPU): `tcp_established_options`, `tcp_syn_options`, `tcp_synack_options`,
`tcp_options_write`, `tcp_v4_send_check`, `tcp_v4_send_synack`,
`tcp_v4_send_reset`, `tcp_v4_send_ack`, `tcp_v6_send_check`, `tcp_v6_send_synack`, `tcp_v6_send_reset`. The module is inert until `enable`.

## Control surface

```sh
# load with patching allowed (and SMP consent on multi-core)
insmod tcp_md5.ko allow_patch=1 allow_smp=1
cat /proc/tcp_md5                # keys, counters, hooks_patched, active
echo "add 9000 127.0.0.1 127.0.0.1 secret" > /proc/tcp_md5
echo "add * 127.0.0.1/32 10.0.0.0/8 hex:00112233445566778899aabbccddeeff" > /proc/tcp_md5
echo "enable"  > /proc/tcp_md5   # patch all 8 entry points (stop_machine)
echo "disable" > /proc/tcp_md5   # restore every patched instruction
echo "del 9000 127.0.0.1 127.0.0.1" > /proc/tcp_md5
echo "flush" > /proc/tcp_md5
echo 0 > /proc/tcp_md5           # reset counters
```

Key syntax: `add <lport|*> [<laddr>] <raddr>[/<prefix>] <key|hex:...>`; lookup
scores the best matching (port, local address, remote prefix) tuple.

## Build and gates

- build: `tools/build_unified_module.sh` (target `tcp_md5`, embedded in the unified `module.zip`)
- probe gate: `tests/qemu_tcp_md5_gate.sh` on the stock Image (loopback: enable →
  8/8 trampolines; plain TCP ok while active; matching key `tx_signed=10 rx_ok=10`;
  wrong key `rx_bad=1`; unsigned to keyed port `rx_missing=1`; unexpected MD5
  `rx_unexpected=1`; disable restores and freezes counters)
- SMP stress gate: `tests/qemu_smp_stress_gate.sh` (4 vCPU MTTCG, `allow_patch=1 allow_smp=1`)
- device: `tests/device_deep_test.sh tcp_md5` (`hooks_patched=8`, `md5-socket-ok`,
  `tx_signed=19 rx_ok=20`, bad key dropped `rx_bad=2`, disable + plain loopback ok)
- static hook audit: `node tools/audit_hook_safety.mjs`

## Verified evidence

- QEMU gate PASS (`GATE_RC=0`), SMP stress gate PASS.
- Device (2026-12-22, boot `72a72194`): `tests/device_deep_test.sh tcp_md5` PASS
  (`RESULT[tcp_md5] fails=0`).

## Limits

- IPv4 only; MD5 only (TCP-AO / RFC 5925 is a separate subsystem, out of scope).
- Keys live in a module table keyed by (lport, laddr?, raddr/prefix) because the
  5.10 `struct tcp_sock` has no `md5sig_info` field when the config is off.
- cgroup-BPF TCP header-option programs are delegated to the original kernel
  option builder when no MD5 key applies; the conflict (BPF hdr-opt flag + MD5
  key) is counted.

The module is built from this tree by `tools/adapt_kernel.sh`; the CFI bridge and the
per-module scaffolding are described in [`docs/ENTRYPOINTS.md`](../../docs/ENTRYPOINTS.md).
