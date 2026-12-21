obj-m += lsm_track.o
lsm_track-y := lsm_track_core.o lsm_track_cfi.o lsm_track_cfi_jt.o
ccflags-y += -DMODULE
ccflags-y += -fno-pic -mcmodel=small
ccflags-y += -fno-stack-protector
ccflags-y += -fno-sanitize=kcfi -fno-sanitize=cfi
