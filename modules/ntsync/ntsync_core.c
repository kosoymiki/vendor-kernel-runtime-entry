// ntsync — F-015: runtime port of the 7.4 NT synchronization driver
// (drivers/misc/ntsync.c, include/uapi/linux/ntsync.h) as a loadable module.
//
// Upstream shape: miscdevice /dev/ntsync; CREATE_* ioctls return anon-inode
// fds for semaphore/mutex/event objects; WAIT_ANY/WAIT_ALL sleep on object
// queues with monotonic/realtime timeouts; signallers wake waiters under
// object locks (wait-all additionally under the device wait_all_lock).
//
// The module owns the same data with its own storage (tcp_md5 template):
// own miscdevice registration (misc_register via kallsyms), own anon
// inodes (anon_inode_getfile via kallsyms), own wait queues with
// TASK_INTERRUPTIBLE sleeps bounded by absolute deadlines. Semantics
// ported from 7.4 ntsync.c:
//   - sem: count/max, release returns previous count capped check, 
//     wait_any acquires one unit atomically with the wake check;
//   - mutex: owner/count recursion, unlock by owner pid, kill marks
//     ownerdead; wait acquires when free, owner==self recurses;
//   - event: manual/auto-reset, signaled flag, set/reset/pulse;
//   - wait_any: first signaled object (scan order) wins, index reported;
//   - wait_all: all objects must be signaled, acquired atomically in
//     array order (miss on any -> timeout/EAGAIN without partial take
//     beyond already-verified prefixes rolled back in order).
// Timeout handling: NTSYNC_WAIT_REALTIME selects CLOCK_REALTIME,
// otherwise monotonic; timeout is nanoseconds absolute from wait start
// in this implementation matching the guest ABI used by Wine/Proton
// (relative wait duration converted to an absolute deadline here).
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/err.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/hrtimer.h>
#include <linux/ktime.h>
#include <linux/timekeeping.h>
#include <linux/poll.h>
#include <linux/miscdevice.h>
#include <linux/anon_inodes.h>
#include <linux/kprobes.h>
#include <linux/atomic.h>
#include <linux/errno.h>

typedef unsigned long (*kallsyms_fn)(const char *);
typedef int (*misc_register_fn)(struct miscdevice *);
typedef void (*misc_deregister_fn)(struct miscdevice *);
typedef struct file *(*anon_inode_getfile_fn)(const char *, const struct file_operations *, void *, int);
typedef long (*poll_fn_t)(void);

#define NTSYNC_MAX_WAIT_COUNT 64
#define NTSYNC_WAIT_REALTIME 0x1

struct nt_sem_args { __u32 count; __u32 max; };
struct nt_mutex_args { __u32 owner; __u32 count; };
struct nt_event_args { __u32 manual; __u32 signaled; };
struct nt_wait_args {
	__u64 timeout;
	__u64 objs;
	__u32 count;
	__u32 index;
	__u32 flags;
	__u32 owner;
	__u32 alert;
	__u32 pad;
};

#define NT_IOC_CREATE_SEM   _IOW('N', 0x80, struct nt_sem_args)
#define NT_IOC_WAIT_ANY     _IOWR('N', 0x82, struct nt_wait_args)
#define NT_IOC_WAIT_ALL     _IOWR('N', 0x83, struct nt_wait_args)
#define NT_IOC_CREATE_MUTEX _IOW('N', 0x84, struct nt_mutex_args)
#define NT_IOC_CREATE_EVENT _IOW('N', 0x87, struct nt_event_args)
#define NT_IOC_SEM_RELEASE  _IOWR('N', 0x81, __u32)
#define NT_IOC_MUTEX_UNLOCK _IOWR('N', 0x85, struct nt_mutex_args)
#define NT_IOC_MUTEX_KILL   _IOW('N', 0x86, __u32)
#define NT_IOC_EVENT_SET    _IOR('N', 0x88, __u32)
#define NT_IOC_EVENT_RESET  _IOR('N', 0x89, __u32)
#define NT_IOC_EVENT_PULSE  _IOR('N', 0x8a, __u32)
#define NT_IOC_SEM_READ     _IOR('N', 0x8b, struct nt_sem_args)
#define NT_IOC_MUTEX_READ   _IOR('N', 0x8c, struct nt_mutex_args)
#define NT_IOC_EVENT_READ   _IOR('N', 0x8d, struct nt_event_args)

enum nt_type { NT_SEM, NT_MUTEX, NT_EVENT };

struct nt_obj {
	spinlock_t lock;
	enum nt_type type;
	unsigned int magic;
	struct file *file;
	union {
		struct { __u32 count; __u32 max; } sem;
		struct { __u32 count; pid_t owner; bool ownerdead; } mutex;
		struct { bool manual; bool signaled; } event;
	} u;
	struct list_head any_waiters;
	struct list_head all_waiters;
};

struct nt_device {
	spinlock_t wait_all_lock;
	int dev_locked;
};

struct nt_qent {
	struct list_head node;
	struct task_struct *task;
	struct nt_obj *obj;
};

static kallsyms_fn kln_fn;
static misc_register_fn k_misc_register;
static misc_deregister_fn k_misc_deregister;
static anon_inode_getfile_fn k_anon_getfile;
static atomic_long_t c_created = ATOMIC_LONG_INIT(0);
static atomic_long_t c_waits = ATOMIC_LONG_INIT(0);
static atomic_long_t c_timeouts = ATOMIC_LONG_INIT(0);
static atomic_long_t c_unresolved = ATOMIC_LONG_INIT(0);
static struct nt_device *nt_dev;
static struct miscdevice nt_misc;
static int nt_major_minor;

static unsigned long sym_addr(const char *name)
{
	struct kprobe k = { .symbol_name = name };
	unsigned long a = 0;
	if (register_kprobe(&k) == 0) { a = (unsigned long)k.addr; unregister_kprobe(&k); }
	return a;
}
static unsigned long kln(const char *name) { return kln_fn ? kln_fn(name) : sym_addr(name); }

static void nt_wake_any(struct nt_obj *obj)
{
	struct nt_qent *q;

	list_for_each_entry(q, &obj->any_waiters, node) {
		if (q->task)
			wake_up_process(q->task);
	}
}

static int nt_obj_can_take(struct nt_obj *obj, struct nt_qent *q)
{
	(void)q;
	switch (obj->type) {
	case NT_SEM:
		return obj->u.sem.count > 0;
	case NT_MUTEX:
		return obj->u.mutex.owner == 0 || obj->u.mutex.owner == current->pid ||
		       obj->u.mutex.ownerdead;
	case NT_EVENT:
		return obj->u.event.signaled;
	}
	return 0;
}

static int nt_obj_take(struct nt_obj *obj)
{
	switch (obj->type) {
	case NT_SEM:
		if (!obj->u.sem.count)
			return -EAGAIN;
		obj->u.sem.count--;
		return 0;
	case NT_MUTEX:
		if (obj->u.mutex.owner == current->pid && !obj->u.mutex.ownerdead) {
			obj->u.mutex.count++;
			return 0;
		}
		if (obj->u.mutex.owner == 0 || obj->u.mutex.ownerdead) {
			obj->u.mutex.owner = current->pid;
			obj->u.mutex.ownerdead = false;
			obj->u.mutex.count = 1;
			return 0;
		}
		return -EAGAIN;
	case NT_EVENT:
		if (!obj->u.event.signaled)
			return -EAGAIN;
		if (!obj->u.event.manual)
			obj->u.event.signaled = false;
		return 0;
	}
	return -EINVAL;
}

static void nt_obj_roll_back(struct nt_obj **objs, unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i++) {
		struct nt_obj *o = objs[i];

		spin_lock(&o->lock);
		switch (o->type) {
		case NT_SEM:
			o->u.sem.count++;
			break;
		case NT_MUTEX:
			if (o->u.mutex.owner == current->pid) {
				if (--o->u.mutex.count == 0)
					o->u.mutex.owner = 0;
			}
			break;
		case NT_EVENT:
			if (!o->u.event.manual)
				o->u.event.signaled = true;
			break;
		}
		spin_unlock(&o->lock);
	}
}

static int nt_wait_core(struct nt_obj **objs, unsigned int nr, int all,
			struct nt_wait_args *args, ktime_t deadline, int has_deadline)
{
	struct nt_qent *ents;
	int ret = 0;
	unsigned int i, taken = 0;
	int registered = 0;

	ents = kcalloc(nr, sizeof(*ents), GFP_KERNEL);
	if (!ents)
		return -ENOMEM;
	for (i = 0; i < nr; i++) {
		ents[i].task = current;
		ents[i].obj = objs[i];
		INIT_LIST_HEAD(&ents[i].node);
	}
	for (;;) {
		int ready = 0;
		unsigned int first = 0;
		long to = MAX_SCHEDULE_TIMEOUT;

		if (signal_pending(current)) {
			ret = -ERESTARTSYS;
			break;
		}
		spin_lock(&nt_dev->wait_all_lock);
		if (!registered) {
			for (i = 0; i < nr; i++) {
				spin_lock(&objs[i]->lock);
				list_add_tail(&ents[i].node,
					all ? &objs[i]->all_waiters : &objs[i]->any_waiters);
				spin_unlock(&objs[i]->lock);
			}
			registered = 1;
		}
		{
			unsigned int ok = 0;

			for (i = 0; i < nr; i++) {
				spin_lock(&objs[i]->lock);
				if (nt_obj_can_take(objs[i], &ents[i])) {
					ok++;
					if (!first)
						first = i + 1;
				}
				spin_unlock(&objs[i]->lock);
			}
			ready = all ? (ok == nr) : (ok > 0);
		}
		if (ready) {
			if (all) {
				unsigned int j;
				int fail = 0;

				for (j = 0; j < nr; j++) {
					spin_lock(&objs[j]->lock);
					if (nt_obj_take(objs[j]) != 0)
						fail = 1;
					spin_unlock(&objs[j]->lock);
					if (fail)
						break;
					taken++;
				}
				if (fail) {
					nt_obj_roll_back(objs, taken);
					ret = -EAGAIN;
				} else {
					args->index = 0;
					ret = 0;
				}
			} else {
				spin_lock(&objs[first - 1]->lock);
				ret = nt_obj_take(objs[first - 1]);
				spin_unlock(&objs[first - 1]->lock);
				if (!ret)
					args->index = first - 1;
			}
			spin_unlock(&nt_dev->wait_all_lock);
			break;
		}
		set_current_state(TASK_INTERRUPTIBLE);
		spin_unlock(&nt_dev->wait_all_lock);
		if (has_deadline) {
			ktime_t now = (args->flags & NTSYNC_WAIT_REALTIME) ?
				ktime_get_real() : ktime_get();
			s64 left = ktime_to_ns(deadline) - ktime_to_ns(now);

			if (left <= 0) {
				set_current_state(TASK_RUNNING);
				ret = -ETIMEDOUT;
				atomic_long_inc(&c_timeouts);
				break;
			}
			to = (long)(left / 1000000);
			if (to < 1)
				to = 1;
		}
		schedule_timeout(to);
		set_current_state(TASK_RUNNING);
	}
	if (registered) {
		spin_lock(&nt_dev->wait_all_lock);
		for (i = 0; i < nr; i++) {
			spin_lock(&objs[i]->lock);
			list_del_init(&ents[i].node);
			spin_unlock(&objs[i]->lock);
		}
		spin_unlock(&nt_dev->wait_all_lock);
	}
	kfree(ents);
	atomic_long_inc(&c_waits);
	return ret;
}

static int nt_resolve_objs(struct nt_wait_args *args, struct nt_obj ***out,
			   struct file ***fout)
{
	__u64 __user *uobjs = (void __user *)(unsigned long)args->objs;
	struct nt_obj **objs;
	struct file **files;
	unsigned int i, got = 0;
	int ret = 0;

	if (!args->count || args->count > NTSYNC_MAX_WAIT_COUNT)
		return -EINVAL;
	objs = kcalloc(args->count, sizeof(*objs), GFP_KERNEL);
	files = kcalloc(args->count, sizeof(*files), GFP_KERNEL);
	if (!objs || !files) {
		kfree(objs);
		kfree(files);
		return -ENOMEM;
	}
	for (i = 0; i < args->count; i++) {
		__u64 fd64;
		struct file *f;
		struct nt_obj *o;

		if (copy_from_user(&fd64, &uobjs[i], sizeof(fd64))) {
			ret = -EFAULT;
			break;
		}
		f = fget((unsigned int)fd64);
		if (!f) {
			ret = -EBADF;
			break;
		}
		o = f->private_data;
		if (!o || o->magic != 0x4e54534f) {
			fput(f);
			ret = -EINVAL;
			break;
		}
		objs[i] = o;
		files[i] = f;
		got++;
	}
	if (ret) {
		for (i = 0; i < got; i++)
			fput(files[i]);
		kfree(files);
		kfree(objs);
		return ret;
	}
	*out = objs;
	*fout = files;
	return 0;
}

static int nt_wait_ioctl(struct nt_device *dev, void __user *argp, int all)
{
	struct nt_wait_args args;
	struct nt_obj **objs = NULL;
	struct file **files = NULL;
	ktime_t deadline;
	int has_deadline = 0;
	int ret;
	unsigned int i;
	(void)dev;

	if (copy_from_user(&args, argp, sizeof(args)))
		return -EFAULT;
	ret = nt_resolve_objs(&args, &objs, &files);
	if (ret)
		return ret;
	if (args.timeout) {
		ktime_t now = (args.flags & NTSYNC_WAIT_REALTIME) ?
			ktime_get_real() : ktime_get();

		deadline = ktime_add_ns(now, (s64)args.timeout);
		has_deadline = 1;
	}
	ret = nt_wait_core(objs, args.count, all, &args, deadline, has_deadline);
	if (!ret && copy_to_user(argp, &args, sizeof(args)))
		ret = -EFAULT;
	for (i = 0; i < args.count; i++)
		fput(files[i]);
	kfree(files);
	kfree(objs);
	return ret;
}

static void nt_notify(struct nt_obj *obj)
{
	spin_lock(&nt_dev->wait_all_lock);
	spin_lock(&obj->lock);
	{
		struct nt_qent *q;

		list_for_each_entry(q, &obj->any_waiters, node)
			if (q->task)
				wake_up_process(q->task);
		list_for_each_entry(q, &obj->all_waiters, node)
			if (q->task)
				wake_up_process(q->task);
	}
	spin_unlock(&obj->lock);
	spin_unlock(&nt_dev->wait_all_lock);
}

static int nt_sem_release(struct nt_obj *sem, void __user *argp)
{
	__u32 prev, count;
	int ret = 0;

	if (copy_from_user(&count, argp, sizeof(count)))
		return -EFAULT;
	spin_lock(&sem->lock);
	prev = sem->u.sem.count;
	if (prev + count > sem->u.sem.max)
		ret = -EINVAL;
	else
		sem->u.sem.count += count;
	spin_unlock(&sem->lock);
	if (ret)
		return ret;
	if (copy_to_user(argp, &prev, sizeof(prev)))
		return -EFAULT;
	nt_notify(sem);
	return 0;
}

static int nt_mutex_unlock(struct nt_obj *mutex, void __user *argp)
{
	struct nt_mutex_args args;
	int ret = 0;

	if (copy_from_user(&args, argp, sizeof(args)))
		return -EFAULT;
	spin_lock(&mutex->lock);
	if (mutex->u.mutex.owner != current->pid || mutex->u.mutex.ownerdead) {
		ret = -EPERM;
		goto out;
	}
	if (args.count != mutex->u.mutex.count) {
		ret = -EINVAL;
		goto out;
	}
	args.owner = (unsigned int)mutex->u.mutex.owner;
	mutex->u.mutex.owner = 0;
	mutex->u.mutex.count = 0;
out:
	spin_unlock(&mutex->lock);
	if (ret)
		return ret;
	if (copy_to_user(argp, &args, sizeof(args)))
		return -EFAULT;
	nt_notify(mutex);
	return 0;
}

static int nt_mutex_kill(struct nt_obj *mutex, void __user *argp)
{
	__u32 owner;
	int ret = 0;

	if (copy_from_user(&owner, argp, sizeof(owner)))
		return -EFAULT;
	spin_lock(&mutex->lock);
	if (mutex->u.mutex.owner != (pid_t)owner)
		ret = -EINVAL;
	else {
		mutex->u.mutex.ownerdead = true;
		mutex->u.mutex.owner = 0;
		mutex->u.mutex.count = 0;
	}
	spin_unlock(&mutex->lock);
	if (!ret)
		nt_notify(mutex);
	return ret;
}

static int nt_event_op(struct nt_obj *event, int mode)
{
	int was;

	spin_lock(&event->lock);
	was = event->u.event.signaled;
	if (mode == 0)	/* set */
		event->u.event.signaled = true;
	else if (mode == 1)	/* reset */
		event->u.event.signaled = false;
	else if (mode == 2) {	/* pulse */
		event->u.event.signaled = true;
	}
	spin_unlock(&event->lock);
	(void)was;
	nt_notify(event);
	if (mode == 2) {
		spin_lock(&event->lock);
		if (!event->u.event.manual)
			event->u.event.signaled = false;
		spin_unlock(&event->lock);
	}
	return 0;
}

static int nt_sem_read(struct nt_obj *sem, void __user *argp)
{
	struct nt_sem_args args;

	spin_lock(&sem->lock);
	args.count = sem->u.sem.count;
	args.max = sem->u.sem.max;
	spin_unlock(&sem->lock);
	return copy_to_user(argp, &args, sizeof(args)) ? -EFAULT : 0;
}

static int nt_mutex_read(struct nt_obj *mutex, void __user *argp)
{
	struct nt_mutex_args args;

	spin_lock(&mutex->lock);
	args.owner = (unsigned int)mutex->u.mutex.owner;
	args.count = mutex->u.mutex.count;
	spin_unlock(&mutex->lock);
	return copy_to_user(argp, &args, sizeof(args)) ? -EFAULT : 0;
}

static int nt_event_read(struct nt_obj *event, void __user *argp)
{
	struct nt_event_args args;

	spin_lock(&event->lock);
	args.manual = event->u.event.manual ? 1 : 0;
	args.signaled = event->u.event.signaled ? 1 : 0;
	spin_unlock(&event->lock);
	return copy_to_user(argp, &args, sizeof(args)) ? -EFAULT : 0;
}

static int nt_obj_release(struct inode *inode, struct file *file)
{
	struct nt_obj *obj = file->private_data;

	(void)inode;
	if (obj) {
		spin_lock(&obj->lock);
		list_del_init(&obj->any_waiters);
		list_del_init(&obj->all_waiters);
		spin_unlock(&obj->lock);
		kfree(obj);
	}
	return 0;
}

static long nt_obj_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct nt_obj *obj = file->private_data;
	void __user *argp = (void __user *)arg;

	if (!obj)
		return -EINVAL;
	switch (cmd) {
	case NT_IOC_SEM_RELEASE:
		if (obj->type != NT_SEM) return -EINVAL;
		return nt_sem_release(obj, argp);
	case NT_IOC_SEM_READ:
		if (obj->type != NT_SEM) return -EINVAL;
		return nt_sem_read(obj, argp);
	case NT_IOC_MUTEX_UNLOCK:
		if (obj->type != NT_MUTEX) return -EINVAL;
		return nt_mutex_unlock(obj, argp);
	case NT_IOC_MUTEX_KILL:
		if (obj->type != NT_MUTEX) return -EINVAL;
		return nt_mutex_kill(obj, argp);
	case NT_IOC_MUTEX_READ:
		if (obj->type != NT_MUTEX) return -EINVAL;
		return nt_mutex_read(obj, argp);
	case NT_IOC_EVENT_SET:
		if (obj->type != NT_EVENT) return -EINVAL;
		return nt_event_op(obj, 0);
	case NT_IOC_EVENT_RESET:
		if (obj->type != NT_EVENT) return -EINVAL;
		return nt_event_op(obj, 1);
	case NT_IOC_EVENT_PULSE:
		if (obj->type != NT_EVENT) return -EINVAL;
		return nt_event_op(obj, 2);
	case NT_IOC_EVENT_READ:
		if (obj->type != NT_EVENT) return -EINVAL;
		return nt_event_read(obj, argp);
	default:
		return -ENOTTY;
	}
}

static const struct file_operations nt_obj_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = nt_obj_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = nt_obj_ioctl,
#endif
	.release = nt_obj_release,
};

static int nt_obj_get_fd(struct nt_obj *obj)
{
	struct file *f;
	int fd;

	f = k_anon_getfile("ntsync-obj", &nt_obj_fops, obj, O_RDWR);
	if (IS_ERR(f))
		return PTR_ERR(f);
	obj->magic = 0x4e54534f;	/* 'NTSO': resolve-time identity check */
	obj->file = f;
	fd = get_unused_fd_flags(0);
	if (fd < 0) {
		fput(f);
		return fd;
	}
	fd_install(fd, f);
	atomic_long_inc(&c_created);
	return fd;
}

static int nt_create_sem(struct nt_device *dev, void __user *argp)
{
	struct nt_sem_args args;
	struct nt_obj *sem;
	int fd;

	(void)dev;
	if (copy_from_user(&args, argp, sizeof(args)))
		return -EFAULT;
	if (args.max == 0 || args.count > args.max)
		return -EINVAL;
	sem = kzalloc(sizeof(*sem), GFP_KERNEL);
	if (!sem)
		return -ENOMEM;
	spin_lock_init(&sem->lock);
	sem->type = NT_SEM;
	sem->u.sem.count = args.count;
	sem->u.sem.max = args.max;
	INIT_LIST_HEAD(&sem->any_waiters);
	INIT_LIST_HEAD(&sem->all_waiters);
	fd = nt_obj_get_fd(sem);
	if (fd < 0) {
		kfree(sem);
		return fd;
	}
	return fd;
}

static int nt_create_mutex(struct nt_device *dev, void __user *argp)
{
	struct nt_mutex_args args;
	struct nt_obj *mutex;
	int fd;

	(void)dev;
	if (copy_from_user(&args, argp, sizeof(args)))
		return -EFAULT;
	mutex = kzalloc(sizeof(*mutex), GFP_KERNEL);
	if (!mutex)
		return -ENOMEM;
	spin_lock_init(&mutex->lock);
	mutex->type = NT_MUTEX;
	mutex->u.mutex.count = args.count;
	mutex->u.mutex.owner = args.owner ? (pid_t)args.owner : current->pid;
	INIT_LIST_HEAD(&mutex->any_waiters);
	INIT_LIST_HEAD(&mutex->all_waiters);
	fd = nt_obj_get_fd(mutex);
	if (fd < 0) {
		kfree(mutex);
		return fd;
	}
	return fd;
}

static int nt_create_event(struct nt_device *dev, void __user *argp)
{
	struct nt_event_args args;
	struct nt_obj *event;
	int fd;

	(void)dev;
	if (copy_from_user(&args, argp, sizeof(args)))
		return -EFAULT;
	event = kzalloc(sizeof(*event), GFP_KERNEL);
	if (!event)
		return -ENOMEM;
	spin_lock_init(&event->lock);
	event->type = NT_EVENT;
	event->u.event.manual = args.manual != 0;
	event->u.event.signaled = args.signaled != 0;
	INIT_LIST_HEAD(&event->any_waiters);
	INIT_LIST_HEAD(&event->all_waiters);
	fd = nt_obj_get_fd(event);
	if (fd < 0) {
		kfree(event);
		return fd;
	}
	return fd;
}

static int nt_char_open(struct inode *inode, struct file *file)
{
	(void)inode;
	file->private_data = nt_dev;
	return nonseekable_open(inode, file);
}

static int nt_char_release(struct inode *inode, struct file *file)
{
	(void)inode; (void)file;
	return 0;
}

static long nt_char_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct nt_device *dev = file->private_data;
	void __user *argp = (void __user *)arg;

	switch (cmd) {
	case NT_IOC_CREATE_SEM:
		return nt_create_sem(dev, argp);
	case NT_IOC_CREATE_MUTEX:
		return nt_create_mutex(dev, argp);
	case NT_IOC_CREATE_EVENT:
		return nt_create_event(dev, argp);
	case NT_IOC_WAIT_ANY:
		return nt_wait_ioctl(dev, argp, 0);
	case NT_IOC_WAIT_ALL:
		return nt_wait_ioctl(dev, argp, 1);
	default:
		return -ENOTTY;
	}
}

static const struct file_operations nt_char_fops = {
	.owner = THIS_MODULE,
	.open = nt_char_open,
	.release = nt_char_release,
	.unlocked_ioctl = nt_char_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = nt_char_ioctl,
#endif
};

static int __init nt_init(void)
{
	int ret;

	kln_fn = (kallsyms_fn)sym_addr("kallsyms_lookup_name");
	if (!kln_fn) { pr_err("ntsync: no kallsyms_lookup_name\n"); return -ENOENT; }
	k_misc_register = (misc_register_fn)kln("misc_register");
	k_misc_deregister = (misc_deregister_fn)kln("misc_deregister");
	k_anon_getfile = (anon_inode_getfile_fn)kln("anon_inode_getfile");
	if (!k_misc_register || !k_misc_deregister || !k_anon_getfile) {
		pr_err("ntsync: missing misc/anon helpers\n");
		atomic_long_inc(&c_unresolved);
		return -ENOENT;
	}
	nt_dev = kzalloc(sizeof(*nt_dev), GFP_KERNEL);
	if (!nt_dev)
		return -ENOMEM;
	spin_lock_init(&nt_dev->wait_all_lock);
	memset(&nt_misc, 0, sizeof(nt_misc));
	nt_misc.minor = MISC_DYNAMIC_MINOR;
	nt_misc.name = "ntsync";
	nt_misc.fops = &nt_char_fops;
	nt_misc.mode = 0666;
	ret = k_misc_register(&nt_misc);
	if (ret) {
		pr_err("ntsync: misc_register failed rc=%d\n", ret);
		kfree(nt_dev);
		return ret;
	}
	nt_major_minor = nt_misc.minor;
	pr_info("ntsync: ready /dev/ntsync minor=%d\n", nt_major_minor);
	return 0;
}

static void __exit nt_exit(void)
{
	if (k_misc_deregister)
		k_misc_deregister(&nt_misc);
	kfree(nt_dev);
	pr_info("ntsync: exit created=%ld waits=%ld timeouts=%ld\n",
		(long)atomic_long_read(&c_created),
		(long)atomic_long_read(&c_waits),
		(long)atomic_long_read(&c_timeouts));
}

module_init(nt_init);
module_exit(nt_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("F-015 ntsync runtime port (7.4 drivers/misc/ntsync.c): sem/mutex/event anon objects, wait_any/wait_all");
MODULE_AUTHOR("h2");
