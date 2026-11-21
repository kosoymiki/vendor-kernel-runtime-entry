# kmorph on this device: entry points, boundaries, and the implemented substitute

Goal: a kernel fault must not cost the phone, and it must leave a concrete dump
that can be fixed. kmorph (multikernel successor kernel) is the donor idea;
this document records what of it can run here, with evidence, and what runs
instead.

## 1. kmorph port state

`~/src/kmorph-ksu` ports the userspace half (kmorph CLI, kmorphd, kmorph-ctl,
WebUI, service scripts, QEMU+GDB gate). The kernel half is the donor's
`kernel/multikernel/*` + `arch/arm64/multikernel/*` (Linux 7.0 base).

## 2. Kernel entry points that multikernel needs — measured on this device

| entry point | needed by | this kernel (5.10.236 RMX3709) | evidence |
|---|---|---|---|
| `CONFIG_KEXEC_CORE` | kexec image load/exec | **not set** | kernel `.config` |
| `CONFIG_KEXEC_FILE` | file-based kexec, arm64 requirement | **not set** | kernel `.config` |
| `CONFIG_CRASH_DUMP` | crash kernel / `/proc/vmcore` | **not set** | kernel `.config` |
| `CONFIG_DEVMEM` | donor dump path | **not set** | kernel `.config` |
| `CONFIG_MULTIKERNEL` | successor arming | **absent** (symbol does not exist) | `grep -c multikernel /proc/kallsyms` = 0 |
| `/sys/fs/multikernel` | handover state | **ENOENT** | `ls` |
| multikernel-vsock transport | successor RPC | **ENOPROTOOPT** | `kmorph-vsockprobe` |
| `CONFIG_MEMORY_HOTPLUG/HOTREMOVE`, `CONTIG_ALLOC`, `OF_EARLY_FLATTREE` | successor memory | present | kernel `.config` |
| bootloader | deliver a successor Image | **locked** (operator constraint) | no fastboot/OTA path |

Conclusion (observed): a successor kernel cannot be armed, handed over or
delivered on this device without rebuilding the vendor kernel *and* unlocking
the bootloader. That is a delivery boundary, not a port defect; the port keeps
the userspace half complete and gated.

## 3. What exists and is used instead (same outcome: survive + concrete dump)

1. **`panic_on_oops=0`** (`/proc/sys/kernel/panic_on_oops` is writable; verified
   1 -> 0). The class of faults that actually hit us — an oops/`BRK` such as the
   UBSAN trap `brk #0x5512` — then kills only the faulting task: the phone
   stays up and `dmesg` keeps the trace. Re-applied at boot by
   `tools/kpaniclog-arm.sh` (the sysctl is not persistent).
2. **`kpaniclog`** (`modules/kpaniclog/`): a `kmsg_dump` notifier writes the
   printk buffer with raw bios into pre-pinned extents of a `/data` file before
   a real `panic()` resets the device; `tools/kpaniclog_read.py` verifies the
   crc and extracts the text after boot.
3. **Boot re-arm + read** (`tools/kpaniclog-arm.sh`, `tools/kpaniclog-read-boot.sh`):
   run from `service.d` so a panic during boot is captured too, and the last
   dump is appended to `/data/local/tmp/panic-history.log`.
4. **Userspace watchdog (kmorphd pattern):** tail `/proc/kmsg` as root; on an
   oops/panic marker copy the ring to `/data` immediately, so even a reboot that
   beats the raw write leaves a userspace copy.

## 4. Why not patch `panic`/`oops_end`

`panic()` is entered from unrecoverable states; returning from it (text patch or
kprobe override) is undefined behaviour and can corrupt state that the successor
idea would otherwise preserve. The safe levers are the sysctl (`panic_on_oops`),
the dump notifier, and the boot-time re-arm — all used above.

## 5. Verification

- `tests/qemu_kpaniclog_gate.sh` PASS: `sysrq c` panic -> `kpaniclog: dump
  reason=1 len=... err=0`, header `KPLOG1` + payload read back from the target.
- QEMU gates now run with `panic_on_oops=1` and assert `no oops/panic in the
  guest log`, so the oops class that rebooted the phone cannot pass silently
  again.
