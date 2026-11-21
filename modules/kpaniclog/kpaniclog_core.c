// kpaniclog — persistent panic/oops log capture.
//
// Problem: on this device panic_on_oops=1 and Android wipes dmesg on reboot,
// so a kernel panic leaves no trace. ramoops is built in but points at an
// invalid physical region, so pstore stays empty.
//
// Mechanism: register a kmsg_dump notifier. On OOPS/PANIC/EMERG the kernel
// hands us the tail of the printk buffer; we copy it (bounded) together with a
// header (magic, reason, length, crc32, seq, ktime) into a preallocated
// vmalloc buffer and write it with raw bios to a block range supplied by
// userspace (a file pinned by FIEMAP, or a dedicated partition). No filesystem
// and no sleeping locks are used in the dump path.
//
// Userspace:
//   echo "major:minor:start_sector:sector_count" > /proc/kpaniclog
//   cat /proc/kpaniclog        # status
//   echo none > /proc/kpaniclog
//
// The latest dump always starts at the first configured sector.

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/kmsg_dump.h>
#include <linux/blkdev.h>
#include <linux/bio.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/crc32.h>
#include <linux/ktime.h>
#include <linux/mutex.h>
#include <linux/fs.h>

#define KPLOG_MAGIC0 'K'
#define KPLOG_VERSION 1u
#define KPLOG_MAX_EXT 8
#define KPLOG_BUF_SIZE (256u * 1024u)
#define KPLOG_MAX_CHUNK (128u * 1024u)

struct kplog_hdr {
	char magic[8];
	u32 version;
	u32 reason;
	u32 len;
	u32 crc;
	u64 ktime_ns;
	u32 seq;
	u32 reserved;
} __packed;

static struct kmsg_dumper kplog_dumper;
static struct block_device *kplog_bdev;
static u64 kplog_start[KPLOG_MAX_EXT];
static u32 kplog_sectors[KPLOG_MAX_EXT];
static int kplog_ext_n;
static char *kplog_buf;
static unsigned long kplog_seq;
static unsigned long kplog_dumps;
static u32 kplog_last_reason;
static u32 kplog_last_len;
static u32 kplog_last_crc;
static int kplog_last_err;
static DEFINE_MUTEX(kplog_lock);

/* One raw write at a sector offset; the source must be vmalloc'd so that
 * vmalloc_to_page() maps each page for bio_add_page(). */
static int kplog_write_raw(u64 sector, const char *data, unsigned int len)
{
	unsigned int done = 0;

	while (done < len) {
		unsigned int n = min_t(unsigned int, len - done, KPLOG_MAX_CHUNK);
		unsigned int off = 0;
		struct bio *bio;

		bio = bio_alloc_bioset(GFP_ATOMIC, (n + PAGE_SIZE - 1) >> PAGE_SHIFT, NULL);
		if (!bio)
			return -ENOMEM;
		bio_set_dev(bio, kplog_bdev);
		bio->bi_iter.bi_sector = sector + (done >> 9);
		bio->bi_opf = REQ_OP_WRITE | REQ_SYNC;

		while (off < n) {
			unsigned long addr = (unsigned long)(data + done + off);
			unsigned int poff = addr & ~PAGE_MASK;
			unsigned int plen = min_t(unsigned int, PAGE_SIZE - poff, n - off);
			struct page *pg = vmalloc_to_page((void *)addr);

			if (!pg || bio_add_page(bio, pg, plen, poff) != plen) {
				bio_put(bio);
				return -EFAULT;
			}
			off += plen;
		}
		if (submit_bio_wait(bio)) {
			bio_put(bio);
			return -EIO;
		}
		bio_put(bio);
		done += n;
	}
	return 0;
}

static void kplog_dump(struct kmsg_dumper *dumper, enum kmsg_dump_reason reason)
{
	struct kplog_hdr *h;
	size_t len = 0;
	unsigned long off = 0;
	int i;

	if (!kplog_bdev || !kplog_ext_n || !kplog_buf)
		return;
	if (reason != KMSG_DUMP_OOPS && reason != KMSG_DUMP_PANIC &&
	    reason != KMSG_DUMP_EMERG)
		return;
	if (!kmsg_dump_get_buffer(dumper, false, kplog_buf + sizeof(*h),
				  KPLOG_BUF_SIZE - sizeof(*h), &len))
		return;

	h = (struct kplog_hdr *)kplog_buf;
	memset(h, 0, sizeof(*h));
	h->magic[0] = KPLOG_MAGIC0;
	h->magic[1] = 'P';
	h->magic[2] = 'L';
	h->magic[3] = 'O';
	h->magic[4] = 'G';
	h->magic[5] = '1';
	h->version = KPLOG_VERSION;
	h->reason = (u32)reason;
	h->len = (u32)len;
	h->crc = crc32_le(0, kplog_buf + sizeof(*h), len);
	h->ktime_ns = ktime_get_ns();
	h->seq = (u32)(++kplog_seq);

	kplog_last_reason = h->reason;
	kplog_last_len = h->len;
	kplog_last_crc = h->crc;

	for (i = 0; i < kplog_ext_n && off < sizeof(*h) + len; i++) {
		unsigned long room = (unsigned long)kplog_sectors[i] << 9;
		unsigned long bytes = min_t(unsigned long, sizeof(*h) + len - off, room);

		bytes = (bytes + 511UL) & ~511UL;   /* block devices take whole sectors */
		if (bytes > room)
			bytes = room;
		if (off + bytes > KPLOG_BUF_SIZE)
			break;
		memset(kplog_buf + off + min_t(unsigned long, sizeof(*h) + len - off, bytes), 0,
		       bytes - min_t(unsigned long, sizeof(*h) + len - off, bytes));

		kplog_last_err = kplog_write_raw(kplog_start[i], kplog_buf + off, bytes);
		if (kplog_last_err)
			break;
		off += bytes;
	}
	kplog_dumps++;
	pr_info("kpaniclog: dump reason=%u len=%u err=%d seq=%u\n",
		h->reason, h->len, kplog_last_err, h->seq);
}

static char kplog_text[1024];

static ssize_t kplog_read(struct file *file, char __user *ubuf, size_t len, loff_t *ppos)
{
	int n = 0, i;

	(void)file;
	n += snprintf(kplog_text + n, sizeof(kplog_text) - n,
		      "configured=%d extents=%d dumps=%lu seq=%lu\n",
		      kplog_bdev ? 1 : 0, kplog_ext_n, kplog_dumps, kplog_seq);
	n += snprintf(kplog_text + n, sizeof(kplog_text) - n,
		      "last_reason=%u last_len=%u last_crc=%08x last_err=%d\n",
		      kplog_last_reason, kplog_last_len, kplog_last_crc, kplog_last_err);
	for (i = 0; i < kplog_ext_n && n < (int)sizeof(kplog_text); i++)
		n += snprintf(kplog_text + n, sizeof(kplog_text) - n,
			      "ext%d start=%llu sectors=%u\n", i,
			      (unsigned long long)kplog_start[i], kplog_sectors[i]);
	return simple_read_from_buffer(ubuf, len, ppos, kplog_text, n);
}

static void kplog_clear_target(void)
{
	if (kplog_bdev) {
		blkdev_put(kplog_bdev, FMODE_READ | FMODE_WRITE);
		kplog_bdev = NULL;
	}
	kplog_ext_n = 0;
}

static ssize_t kplog_write(struct file *file, const char __user *ubuf,
			   size_t len, loff_t *ppos)
{
	char tmp[160];
	char *p;
	unsigned int maj, min;
	unsigned long long start;
	unsigned int sectors;
	int rc = 0;

	if (len >= sizeof(tmp))
		return -EINVAL;
	if (copy_from_user(tmp, ubuf, len))
		return -EFAULT;
	tmp[len] = 0;
	p = strim(tmp);
	if (!strncmp(p, "writetest", 9)) {
		struct kplog_hdr *h = (struct kplog_hdr *)kplog_buf;
		const char *msg = "kpaniclog writetest";
		size_t mlen = strlen(msg);
		mutex_lock(&kplog_lock);
		if (!kplog_bdev || !kplog_ext_n) {
			mutex_unlock(&kplog_lock);
			return -ENODEV;
		}
		memset(h, 0, sizeof(*h));
		memcpy(h->magic, "KPLOG1", 6);
		h->version = KPLOG_VERSION;
		h->reason = 0xfeed;
		h->len = (u32)mlen;
		h->crc = crc32_le(0, msg, mlen);
		h->ktime_ns = ktime_get_ns();
		h->seq = 0xffff;
		memcpy(kplog_buf + sizeof(*h), msg, mlen);
		kplog_last_err = kplog_write_raw(kplog_start[0], kplog_buf,
						 (sizeof(*h) + mlen + 511) & ~511UL);
		mutex_unlock(&kplog_lock);
		return kplog_last_err ? kplog_last_err : (ssize_t)len;
	}
	if (!strncmp(p, "dump", 4)) {
		kplog_dump(&kplog_dumper, KMSG_DUMP_PANIC);
		return len;
	}
	if (!strncmp(p, "none", 4)) {
		mutex_lock(&kplog_lock);
		kplog_clear_target();
		mutex_unlock(&kplog_lock);
		return len;
	}
	{
		char *colon1 = strchr(p, ':');
		char *colon2 = colon1 ? strchr(colon1 + 1, ':') : NULL;
		char *list, *tok;
		int n = 0;

		if (!colon1 || !colon2)
			return -EINVAL;
		*colon1 = 0;
		*colon2 = 0;
		if (kstrtouint(p, 10, &maj) || kstrtouint(colon1 + 1, 10, &min))
			return -EINVAL;
		list = colon2 + 1;
		mutex_lock(&kplog_lock);
		kplog_clear_target();
		kplog_bdev = blkdev_get_by_dev(MKDEV(maj, min), FMODE_READ | FMODE_WRITE, NULL);
		if (IS_ERR(kplog_bdev)) {
			rc = PTR_ERR(kplog_bdev);
			kplog_bdev = NULL;
			mutex_unlock(&kplog_lock);
			return rc;
		}
		while ((tok = strsep(&list, ",")) && n < KPLOG_MAX_EXT) {
			unsigned long long st;
			unsigned int sc;
			if (sscanf(tok, "%llu:%u", &st, &sc) != 2 || !sc)
				continue;
			kplog_start[n] = st;
			kplog_sectors[n] = sc;
			n++;
		}
		kplog_ext_n = n;
		if (!n) {
			kplog_clear_target();
			rc = -EINVAL;
		}
		mutex_unlock(&kplog_lock);
	}
	if (rc)
		return rc;
	return rc ? rc : (ssize_t)len;
}

static const struct proc_ops kplog_pops = {
	.proc_read = kplog_read,
	.proc_write = kplog_write,
};

static struct proc_dir_entry *kplog_pde;

static int __init kplog_init(void)
{
	kplog_buf = vmalloc(KPLOG_BUF_SIZE);
	if (!kplog_buf)
		return -ENOMEM;
	kplog_dumper.dump = kplog_dump;
	kplog_dumper.max_reason = KMSG_DUMP_OOPS;
	if (kmsg_dump_register(&kplog_dumper)) {
		vfree(kplog_buf);
		kplog_buf = NULL;
		return -ENODEV;
	}
	kplog_pde = proc_create("kpaniclog", 0600, NULL, &kplog_pops);
	pr_info("kpaniclog: ready (buf=%u bytes)\n", KPLOG_BUF_SIZE);
	return 0;
}

static void __exit kplog_exit(void)
{
	kmsg_dump_unregister(&kplog_dumper);
	if (kplog_pde)
		proc_remove(kplog_pde);
	mutex_lock(&kplog_lock);
	kplog_clear_target();
	mutex_unlock(&kplog_lock);
	if (kplog_buf) {
		vfree(kplog_buf);
		kplog_buf = NULL;
	}
	pr_info("kpaniclog: exit\n");
}

module_init(kplog_init);
module_exit(kplog_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Persistent panic/oops log capture to a raw block range");
MODULE_AUTHOR("h2");
