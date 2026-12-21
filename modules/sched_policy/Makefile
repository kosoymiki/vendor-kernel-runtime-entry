obj-m += sched_policy.o
sched_policy-y := sched_policy_core.o sched_policy_cfi.o sched_policy_cfi_jt.o
ccflags-y += -DMODULE
ccflags-y += -fno-pic -mcmodel=small
ccflags-y += -fno-stack-protector
ccflags-y += -fno-sanitize=kcfi -fno-sanitize=cfi
