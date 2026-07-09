// SPDX-License-Identifier: GPL-2.0
/*
 * cahook_example -- a minimal cahook kernel plugin.
 *
 * The smallest useful thing the framework can do: resolve a target, check the
 * bytes that are actually there, replace one 32-bit instruction word with a
 * guarded code patch, and put it back on unload. Copy this as the starting
 * point for a real plugin.
 *
 *   - CAHOOK_BIND_API()            fetch and version-check the framework vtable
 *   - cahook_api->lookup_symbol()  resolve a kernel/module symbol to an address
 *   - cahook_api->read()           guarded read of target memory
 *   - an expected-byte guard       refuse to patch if the site does not match
 *   - cahook_api->patch()          code write + I-cache flush (needs write_enable=1)
 *   - restore on exit              write the saved word back
 *
 * By default it writes a MIPS NOP (0x00000000) over one instruction -- the
 * classic "neutralise this call site" patch. Point it at a symbol and offset:
 *
 *   insmod cahook_example.ko target=some_function offset=0x40 \
 *          expected=0x0c001234
 *
 * or at a raw runtime address (target_address=...). With expected=0 the guard
 * is skipped. The core must have been loaded with write_enable=1 for the patch
 * to take effect.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/types.h>

#include "cahook_core.h"

CAHOOK_PLUGIN_API_DEFINE();

static char *target;
module_param(target, charp, 0400);
MODULE_PARM_DESC(target, "symbol name to resolve (empty to use target_address)");

static unsigned int target_address;
module_param(target_address, uint, 0400);
MODULE_PARM_DESC(target_address, "raw runtime address, used when target is empty");

static unsigned int offset;
module_param(offset, uint, 0400);
MODULE_PARM_DESC(offset, "byte offset added to the resolved address");

static unsigned int expected;
module_param(expected, uint, 0400);
MODULE_PARM_DESC(expected, "expected original 32-bit word; 0 skips the guard");

static unsigned int replacement;	/* default 0 == MIPS NOP */
module_param(replacement, uint, 0400);
MODULE_PARM_DESC(replacement, "replacement 32-bit word (default 0 = NOP)");

static unsigned long patch_addr;
static u32 saved_word;
static bool patched;

static int __init cahook_example_init(void)
{
	u32 cur;
	int ret;

	CAHOOK_BIND_API();

	if (target && target[0]) {
		patch_addr = cahook_api->lookup_symbol(target);
		if (!patch_addr) {
			cahook_err("cahook_example: symbol '%s' not found\n",
				   target);
			return -ENOENT;
		}
	} else if (target_address) {
		patch_addr = target_address;
	} else {
		cahook_err("cahook_example: need target= or target_address=\n");
		return -EINVAL;
	}
	patch_addr += offset;

	ret = cahook_api->read(&cur, patch_addr, sizeof(cur));
	if (ret) {
		cahook_err("cahook_example: read @%08lx failed (%d)\n",
			   patch_addr, ret);
		return ret;
	}
	if (expected && cur != expected) {
		cahook_warn("cahook_example: @%08lx is %08x, expected %08x -- skipping\n",
			    patch_addr, cur, expected);
		return -EINVAL;
	}

	saved_word = cur;
	ret = cahook_api->patch(patch_addr, &replacement, sizeof(replacement));
	if (ret) {
		cahook_err("cahook_example: patch @%08lx failed (%d); core needs write_enable=1\n",
			   patch_addr, ret);
		return ret;
	}
	patched = true;
	cahook_info("cahook_example: @%08lx %08x -> %08x\n",
		    patch_addr, saved_word, replacement);
	return 0;
}

static void __exit cahook_example_exit(void)
{
	if (!patched)
		return;
	if (cahook_api->patch(patch_addr, &saved_word, sizeof(saved_word)))
		cahook_err("cahook_example: restore @%08lx failed\n", patch_addr);
	else
		cahook_info("cahook_example: @%08lx restored to %08x\n",
			    patch_addr, saved_word);
}

module_init(cahook_example_init);
module_exit(cahook_example_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("missing233");
MODULE_DESCRIPTION("cahook example");
MODULE_VERSION("0.1.0");
