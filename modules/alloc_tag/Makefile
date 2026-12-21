obj-m += alloc_tag.o
alloc_tag-y := alloc_tag_core.o alloc_tag_cfi.o alloc_tag_cfi_jt.o
ccflags-y += -DMODULE
ccflags-y += -fno-pic -mcmodel=small
ccflags-y += -fno-stack-protector
ccflags-y += -fno-sanitize=kcfi -fno-sanitize=cfi
