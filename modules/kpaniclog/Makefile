obj-m += kpaniclog.o
kpaniclog-y := kpaniclog_core.o kpaniclog_cfi.o kpaniclog_cfi_jt.o
ccflags-y += -DMODULE
ccflags-y += -fno-pic -mcmodel=small
ccflags-y += -fno-stack-protector
# The dump path calls kallsyms-resolved kernel functions indirectly; the module
# does not need compiler CFI checks for its own calls (the kernel validates
# calls INTO the module, not out of it).
ccflags-y += -fno-sanitize=kcfi -fno-sanitize=cfi
