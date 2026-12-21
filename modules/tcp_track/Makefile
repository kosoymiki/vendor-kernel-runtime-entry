obj-m += tcp_track.o
tcp_track-y := tcp_track_core.o tcp_track_cfi.o tcp_track_cfi_jt.o
ccflags-y += -DMODULE
ccflags-y += -fno-pic -mcmodel=small
ccflags-y += -fno-stack-protector
ccflags-y += -fno-sanitize=kcfi -fno-sanitize=cfi
