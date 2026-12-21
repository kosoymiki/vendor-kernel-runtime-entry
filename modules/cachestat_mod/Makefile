obj-m += cachestat_mod.o
cachestat_mod-y := cachestat_mod_core.o cachestat_mod_cfi.o cachestat_mod_cfi_jt.o
ccflags-y += -DMODULE
ccflags-y += -fno-pic -mcmodel=small
ccflags-y += -fno-stack-protector
ccflags-y += -fno-sanitize=kcfi -fno-sanitize=cfi
