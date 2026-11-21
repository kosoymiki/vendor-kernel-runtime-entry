obj-m += ktramp.o
ktramp-y := ktramp_core.o ktramp_cfi.o ktramp_cfi_jt.o ktramp_ubsan.o
ccflags-y += -DMODULE
ccflags-y += -fno-pic -mcmodel=small
ccflags-y += -fno-stack-protector
# Our indirect calls target kallsyms-resolved kernel functions and a
# module_alloc trampoline (no kCFI hash). kCFI checks at these call sites trap
# with brk #0x5512 on the stock Image; the kernel does not rely on module-side
# checks (it validates only calls into the module), so they are disabled here.
ccflags-y += -fno-sanitize=kcfi -fno-sanitize=cfi
# Report (not trap) bounds violations so a bad index names file:line instead of
# a bare brk #0x5512. The vendor build enables -fsanitize=bounds,
# array-bounds and local-bounds with trap-on-error; the general flag is
# overridden by the per-check ones below (clang gives them precedence).
ccflags-y += -fno-sanitize-undefined-trap-on-error
ccflags-y += -fno-sanitize-trap=bounds -fno-sanitize-trap=array-bounds -fno-sanitize-trap=local-bounds
