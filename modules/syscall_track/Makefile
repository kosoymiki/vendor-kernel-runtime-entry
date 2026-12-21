obj-m += syscall_track.o
syscall_track-y := syscall_track_core.o syscall_track_cfi.o syscall_track_cfi_jt.o
ccflags-y += -DMODULE
ccflags-y += -fno-pic -mcmodel=small
ccflags-y += -fno-stack-protector
ccflags-y += -fno-sanitize=kcfi -fno-sanitize=cfi
