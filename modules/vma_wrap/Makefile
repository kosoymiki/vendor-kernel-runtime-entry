obj-m += vma_wrap.o
vma_wrap-y := vma_wrap_core.o vma_wrap_cfi.o vma_wrap_cfi_jt.o
ccflags-y += -DMODULE
ccflags-y += -fno-pic -mcmodel=small
ccflags-y += -fno-stack-protector
ccflags-y += -fno-sanitize=kcfi -fno-sanitize=cfi
