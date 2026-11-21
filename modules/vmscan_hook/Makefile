obj-m += vmscan_hook.o
vmscan_hook-y := vmscan_hook_core.o vmscan_hook_cfi.o vmscan_hook_cfi_jt.o
ccflags-y += -DMODULE
ccflags-y += -fno-pic -mcmodel=small
ccflags-y += -fno-stack-protector
# Our indirect calls target kallsyms-resolved kernel functions and a
# module_alloc trampoline (no kCFI hash). kCFI checks at these call sites trap
# with brk #0x5512 on the stock Image; the kernel does not rely on module-side
# checks (it validates only calls into the module), so they are disabled here.
ccflags-y += -fno-sanitize=kcfi -fno-sanitize=cfi
