obj-m += damon_ctl.o
damon_ctl-y := damon_ctl_core.o damon_ctl_cfi.o damon_ctl_cfi_jt.o
ccflags-y += -DMODULE
ccflags-y += -fno-pic -mcmodel=small
ccflags-y += -fno-stack-protector
ccflags-y += -fno-sanitize=kcfi -fno-sanitize=cfi
