obj-m += landlock_mod.o
landlock_mod-y := landlock_mod_core.o landlock_mod_cfi.o landlock_mod_cfi_jt.o
ccflags-y += -DMODULE
ccflags-y += -fno-pic -mcmodel=small
ccflags-y += -fno-stack-protector
ccflags-y += -fno-sanitize=kcfi -fno-sanitize=cfi
