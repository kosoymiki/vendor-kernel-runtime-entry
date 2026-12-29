# ntsync — F-015 NT synchronization primitives (7.4 port)

> 🚧 **Active development** — part of a library that grows regularly. New



| field | value |
|---|---|
| module | `ntsync` |
| version | `1.0.0` |
| artifact sha256 | `186682b3445f4e87dd02b726ed90cfbcc4349f7005e0f0955eafdad2c1ed9e79` |
Runtime port of the 7.4 ntsync driver (`drivers/misc/ntsync.c`,
`include/uapi/linux/ntsync.h`) as a loadable module.

## What it does

- Own miscdevice `/dev/ntsync` (dynamic minor, mode 0666).
- `NTSYNC_IOC_CREATE_SEM/MUTEX/EVENT` return anon-inode fds for
  semaphore, mutex and event objects (own storage, own wait queues).
- `NTSYNC_IOC_WAIT_ANY/WAIT_ALL` with nanosecond deadlines
  (monotonic by default, `NTSYNC_WAIT_REALTIME` for realtime);
  layer-style atomic take with rollback on wait-all miss.
- Object ioctls: `SEM_RELEASE/SEM_READ`, `MUTEX_UNLOCK/KILL/READ`,
  `EVENT_SET/RESET/PULSE/READ` — all 14 UAPI commands implemented.
- Producers wake waiters under object locks plus the device
  wait-all lock, mirroring the 7.4 lock ordering.

## Control surface

No /proc surface: the device node is the surface. Load and open
`/dev/ntsync`, create objects, wait on them.

## Build and gates

- build: `tools/build_unified_module.sh` (target `ntsync`, embedded in the unified `module.zip`)
- gate: `tests/qemu_ntsync_gate.sh` (sem acquire/release, event set/wait/timeout)
- probe gate: `tests/qemu_probe_gate.sh` on the stock Image
- static hook audit: `node tools/audit_hook_safety.mjs`
