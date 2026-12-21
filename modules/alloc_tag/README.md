# alloc_tag — BACKPORT-7.4 runtime module

> 🚧 Active development — part of a library that grows regularly. New
> modules and stages land as they pass their QEMU gates; interfaces and
> evidence are updated together.

F-004 alloc_tag side table: __alloc_pages/__free_pages caller-slot counters. Hooks real 5.10 kernel symbols via kprobes (resolved through
kallsyms), keeps side-table counters, exposes them read-only at
/proc/alloc_tag (write 0 resets counters). No kernel text is patched and no
behavior changes unless stated here.

Track: docs/BACKPORT-7.4.md. Gate: tests/qemu_probe_gate.sh on the stock
Image, then one-by-one ksud insmod on device under the forensic watcher.
