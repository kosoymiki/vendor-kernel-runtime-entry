obj-m += memcg_track.o
memcg_track-y := memcg_track_core.o memcg_track_cfi.o memcg_track_cfi_jt.o
ccflags-y += -DMODULE
ccflags-y += -fno-pic -mcmodel=small
ccflags-y += -fno-stack-protector
ccflags-y += -fno-sanitize=kcfi -fno-sanitize=cfi
