obj-m += ntsync.o
ntsync-y := ntsync_core.o ntsync_cfi.o ntsync_cfi_jt.o
ccflags-y += -DMODULE
ccflags-y += -fno-pic -mcmodel=small
ccflags-y += -fno-stack-protector
ccflags-y += -fno-sanitize=kcfi -fno-sanitize=cfi
