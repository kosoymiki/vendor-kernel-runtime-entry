obj-m += sched_track.o
sched_track-y := sched_track_core.o sched_track_cfi.o sched_track_cfi_jt.o
ccflags-y += -DMODULE
ccflags-y += -fno-pic -mcmodel=small
ccflags-y += -fno-stack-protector
ccflags-y += -fno-sanitize=kcfi -fno-sanitize=cfi
