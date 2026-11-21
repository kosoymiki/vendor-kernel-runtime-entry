// UBSAN reporting shims: the vendor kernel builds with
// -fsanitize-undefined-trap-on-error, so an out-of-bounds index becomes a bare
// brk #0x5512 and (with panic_on_oops=1) a panic with no source location.
// Compiling this module without the trap and providing these handlers turns the
// same bug into a file:line + index report that survives in dmesg.
#include <linux/kernel.h>
#include <linux/module.h>

struct kt_ubsan_loc { const char *file; unsigned int line; unsigned int col; };
struct kt_ubsan_oob { struct kt_ubsan_loc loc; void *array_type; void *index_type; };

static void kt_ubsan_report(const char *kind, void *data, unsigned long index)
{
	struct kt_ubsan_oob *d = data;

	if (!d) {
		pr_err("ktramp: UBSAN %s (no data)\n", kind);
		return;
	}
	pr_err("ktramp: UBSAN %s at %s:%u:%u index=%lu\n", kind,
	       d->loc.file ? d->loc.file : "?", d->loc.line, d->loc.col, index);
}

void __ubsan_handle_out_of_bounds(void *data, void *index)
{
	kt_ubsan_report("out-of-bounds", data, (unsigned long)index);
}
void __ubsan_handle_out_of_bounds_abort(void *data, void *index)
{
	kt_ubsan_report("out-of-bounds(abort)", data, (unsigned long)index);
}
void __ubsan_handle_local_out_of_bounds(void *data, void *index)
{
	kt_ubsan_report("local-out-of-bounds", data, (unsigned long)index);
}
void __ubsan_handle_local_out_of_bounds_abort(void *data, void *index)
{
	kt_ubsan_report("local-out-of-bounds(abort)", data, (unsigned long)index);
}
