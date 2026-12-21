obj-m += iouring_track.o
iouring_track-y := iouring_track_core.o iouring_track_cfi.o iouring_track_cfi_jt.o
ccflags-y += -DMODULE
ccflags-y += -fno-pic -mcmodel=small
ccflags-y += -fno-stack-protector
ccflags-y += -fno-sanitize=kcfi -fno-sanitize=cfi
