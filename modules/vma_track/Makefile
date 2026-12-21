obj-m += vma_track.o
vma_track-y := vma_track_core.o vma_track_cfi.o vma_track_cfi_jt.o
ccflags-y += -DMODULE
ccflags-y += -fno-pic -mcmodel=small
ccflags-y += -fno-stack-protector
ccflags-y += -fno-sanitize=kcfi -fno-sanitize=cfi
