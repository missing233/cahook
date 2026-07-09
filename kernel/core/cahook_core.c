#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/io.h>
#include <linux/interrupt.h>
#include <linux/kmod.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/preempt.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/stringify.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/workqueue.h>
#include <stdarg.h>


#include "cahook_uapi.h"
#include "cahook_core.h"
#include "cahook_platform.h"

#define CAHOOK_VERSION "0.3.3"
#define CAHOOK_MAX_RANGES 32
#define CAHOOK_MAX_PATCHES 32
#define CAHOOK_MAX_HOOKS 4096
#define CAHOOK_MAX_SCFG_KEYS 64
#define CAHOOK_MAX_SDK_RULES 256
#define CAHOOK_MAX_MODULE_WATCHES 32
#define CAHOOK_MAX_MODULE_NOTIFY_CALLS 8
#define CAHOOK_TRAMP_WORDS 16
#define CAHOOK_HOOK_WORDS 4
/* ca_scfg_read SDK bridge: remap client slot 398 -> platform slot 472 */
#define CAHOOK_SCFG_SDK_CLIENT_SLOT 398U
#define CAHOOK_SCFG_SDK_PLATFORM_SLOT 472U
#define CAHOOK_SCFG_SDK_PAYLOAD_LEN 1096U

/* MIPS instruction encoding helpers */
#define MIPS_OP_J 0x02U
#define MIPS_OP_LUI 0x0fU
#define MIPS_OP_ORI 0x0dU
#define MIPS_REG_T9 25U
#define MIPS_FUNCT_JR 0x08U

static unsigned int resolver_addr;
module_param(resolver_addr, uint, 0400);
MODULE_PARM_DESC(resolver_addr, "Runtime address of kallsyms_lookup_name");

static unsigned int icache_flush_addr;
module_param(icache_flush_addr, uint, 0400);
MODULE_PARM_DESC(icache_flush_addr, "Runtime address of rlx_flush_icache_range");

static char *sdk_log_mute = "ca_eth_port_stats_get,cap_mdio";
module_param(sdk_log_mute, charp, 0644);
MODULE_PARM_DESC(sdk_log_mute,
	"Comma-separated SDK api-name prefixes whose per-dispatch debug log is suppressed (high-frequency pollers that would flood the console); runtime-writable");

static unsigned int write_enable;
module_param(write_enable, uint, 0400);
MODULE_PARM_DESC(write_enable, "Enable guarded write and hook operations");

static unsigned int profile = CAHOOK_DEFAULT_PLATFORM_PROFILE;
module_param(profile, uint, 0400);
MODULE_PARM_DESC(profile, "Hardware safety profile (0=none, 1=saturn2_sfu, 2=saturn_sfpplus)");

static unsigned int sdk_cb_addr;
module_param(sdk_cb_addr, uint, 0400);
MODULE_PARM_DESC(sdk_cb_addr, "ca-sdk-cb::ca_sdk_kern_api_cb address for SDK-slot bridging");

static unsigned int scfg_sdk_bridge_enable = 1;
module_param(scfg_sdk_bridge_enable, uint, 0400);
MODULE_PARM_DESC(scfg_sdk_bridge_enable, "bridge client ca_scfg_read SDK slot to platform slot");

static char *plugin_conf = "/etc/cahook/kernel.conf";
module_param(plugin_conf, charp, 0400);
MODULE_PARM_DESC(plugin_conf,
	"Config listing plugin kernel modules to auto-load, one 'module [param=val ...]' per line");

int cahook_log_level = CAHOOK_LOG_INFO;
module_param(cahook_log_level, int, 0644);
MODULE_PARM_DESC(cahook_log_level,
		 "plugin log verbosity: 0=err 1=warn 2=info 3=debug (default 2)");

static int (*ca_printf_fn)(const char *fmt, ...);

static unsigned long cahook_lookup_kernel_symbol(const char *name);
static int cahook_kernel_read(void *dst, unsigned long address, u32 length);
static int cahook_kernel_write(unsigned long address, const void *src, u32 length);
static int cahook_kernel_patch(unsigned long address, const void *src, u32 length);
static unsigned long cahook_kernel_search(unsigned long start, u32 length,
					  const void *pattern, const void *mask,
					  u32 pattern_len);
static int cahook_hook_install_kernel(const char *target_name, void *replacement,
				      void **original, u32 *hook_id);
static int cahook_hook_install_address_kernel(unsigned long target,
					      void *replacement, void **original,
					      u32 *hook_id);
static int cahook_hook_remove_kernel(u32 hook_id);
static int cahook_mmio_map(u32 physical, u32 size, struct cahook_mmio_win *out);
static void cahook_mmio_unmap(struct cahook_mmio_win *win);
static int cahook_mmio_read32_kernel(u32 physical, u32 *value);
static int cahook_mmio_rmw32_kernel(u32 physical, u32 mask, u32 value,
				    u32 *old_value, u32 *new_value);
static int cahook_mmio_rmw_batch_kernel(struct cahook_mmio_rmw_op *operations,
					u32 count);
static int cahook_scfg_register_keys(const char *owner,
				     const struct cahook_scfg_key *keys,
				     u32 count, u32 log_limit,
				     u32 *registration_id);
static int cahook_scfg_unregister_keys(u32 registration_id);
static int cahook_scfg_read_u8(const char *key, u8 *value);
static int cahook_scfg_read_u32(const char *key, u32 *value);
static int cahook_scfg_enable_sdk_bridge(unsigned long sdk_cb_addr);
static int cahook_sdk_register_rules(const char *owner, unsigned long sdk_cb_addr,
				     const struct cahook_sdk_rule *rules,
				     u32 count, u32 log_limit,
				     u32 *registration_id);
static int cahook_sdk_unregister_rules(u32 registration_id);
static int cahook_sdk_call_platform(u16 platform_slot, u16 platform_payload_len,
				    u8 *packet);
static int cahook_module_watch_register(const char *owner,
					struct module *owner_module,
					const char *module_name, u32 event_mask,
					cahook_module_watch_fn callback,
					void *context, u32 log_limit,
					u32 *registration_id);
static int cahook_module_watch_unregister(u32 registration_id);

static __printf(2, 3) void cahook_log_emit(int level, const char *fmt, ...)
{
	char buf[512];
	va_list args;

	va_start(args, fmt);
	vscnprintf(buf, sizeof(buf), fmt, args);
	va_end(args);

	if (!ca_printf_fn)
		ca_printf_fn = (int (*)(const char *, ...))
			cahook_lookup_kernel_symbol("ca_printf");

	if (ca_printf_fn) {
		ca_printf_fn("%s", buf);
		return;
	}

	switch (level) {
	case CAHOOK_LOG_ERR:
		printk(KERN_ERR "%s", buf);
		break;
	case CAHOOK_LOG_WARN:
		printk(KERN_WARNING "%s", buf);
		break;
	default:
		printk(KERN_INFO "%s", buf);
		break;
	}
}

/* Resolved at init from kallsyms; vendor kernels don't export these directly */
typedef unsigned long (*kallsyms_lookup_name_fn_t)(const char *name);
typedef int (*probe_kernel_read_fn_t)(void *dst, const void *src, size_t size);
typedef int (*probe_kernel_write_fn_t)(void *dst, const void *src, size_t size);
typedef void (*icache_flush_fn_t)(unsigned long start, unsigned long end);
typedef void (*synchronize_sched_fn_t)(void);
typedef struct module *(*module_address_fn_t)(unsigned long address);
typedef int (*scfg_read_fn_t)(u32 device_id, const char *config_id,
			      u32 length, void *buffer);

struct cahook_range {
	u32 start;
	u32 length;
	u32 flags;
	bool used;
};

/* Per-fd state: write operations require unlock token + explicit range grants */
struct cahook_file_ctx {
	bool unlocked;
	struct cahook_range ranges[CAHOOK_MAX_RANGES];
};

static kallsyms_lookup_name_fn_t lookup_name_fn;
static probe_kernel_read_fn_t probe_read_fn;
static probe_kernel_write_fn_t probe_write_fn;
static icache_flush_fn_t flush_icache_fn;
static synchronize_sched_fn_t sync_sched_fn;
static module_address_fn_t module_address_fn;

struct cahook_patch_record {
	u32 id;
	u32 address;
	u32 length;
	u8 original[CAHOOK_PATCH_MAX];
	bool code;
	bool active;
};

struct cahook_hook_record {
	u32 id;
	u32 target;
	u32 replacement;
	u32 trampoline;
	u32 original[CAHOOK_HOOK_WORDS];
	bool active;
};

struct cahook_scfg_record {
	u32 registration_id;
	char owner[CAHOOK_NAME_MAX];
	char name[CAHOOK_NAME_MAX];
	enum cahook_scfg_value_type type;
	u32 value;
	u32 log_limit;
	u32 log_count;
	bool active;
};

struct cahook_sdk_record {
	u32 registration_id;
	char owner[CAHOOK_NAME_MAX];
	char name[CAHOOK_SDK_RULE_NAME_MAX];
	u16 client_slot;
	u16 platform_slot;
	u16 payload_len;
	u32 log_limit;
	u32 log_count;
	cahook_sdk_handler_fn handler;
	void *context;
	bool active;
};

struct cahook_module_watch_record {
	u32 registration_id;
	char owner[CAHOOK_NAME_MAX];
	char module_name[MODULE_NAME_LEN];
	u32 event_mask;
	u32 log_limit;
	u32 log_count;
	cahook_module_watch_fn callback;
	void *context;
	struct module *owner_module;
	bool active;
};

/* Snapshot taken under lock, callbacks run outside lock to avoid deadlock */
struct cahook_module_watch_call {
	u32 registration_id;
	char owner[CAHOOK_NAME_MAX];
	cahook_module_watch_fn callback;
	void *context;
	bool log;
};

static struct cahook_patch_record patches[CAHOOK_MAX_PATCHES];
static struct cahook_hook_record hooks[CAHOOK_MAX_HOOKS];
static struct cahook_scfg_record scfg_records[CAHOOK_MAX_SCFG_KEYS];
static struct cahook_sdk_record sdk_records[CAHOOK_MAX_SDK_RULES];
static struct cahook_module_watch_record
	module_watch_records[CAHOOK_MAX_MODULE_WATCHES];
static DEFINE_MUTEX(cahook_lock);
static DEFINE_SPINLOCK(cahook_scfg_lock);
static DEFINE_SPINLOCK(cahook_sdk_lock);
static u32 next_record_id = 1;
static u32 scfg_hook_id;
static int (*scfg_original_read)(u32, const char *, u32, void *);
static u32 sdk_hook_id;
static u32 sdk_hook_target;
static u32 scfg_sdk_registration_id;
static int (*sdk_original_cb)(u8 *packet);
static bool module_notifier_active;

/* Pre-allocated executable trampoline area in a dedicated .text section.
 * Each hook slot gets CAHOOK_TRAMP_WORDS words for the relocated prologue
 * plus the continuation jump back into the original function body. */
asm(
".pushsection .text.cahook_tramp,\"ax\",@progbits\n"
".balign 16\n"
".global cahook_trampoline_area\n"
"cahook_trampoline_area:\n"
".space " __stringify(CAHOOK_MAX_HOOKS * CAHOOK_TRAMP_WORDS * 4) "\n"
".global cahook_trampoline_area_end\n"
"cahook_trampoline_area_end:\n"
".popsection\n");

extern u32 cahook_trampoline_area[];
extern u32 cahook_trampoline_area_end[];

static bool valid_kernel_address(u32 address, u32 length)
{
	u64 end = (u64)address + length;

	return address >= 0x80000000U && length > 0 &&
	       end <= 0x100000000ULL && end > address;
}

static int safe_read(void *dst, u32 address, u32 length)
{
	if (!probe_read_fn)
		return -ENOSYS;
	if (!valid_kernel_address(address, length))
		return -EINVAL;
	return probe_read_fn(dst, (const void *)(unsigned long)address, length);
}

static int safe_write(u32 address, const void *src, u32 length, bool code)
{
	int ret;

	if (!probe_write_fn)
		return -ENOSYS;
	if (!valid_kernel_address(address, length))
		return -EINVAL;

	ret = probe_write_fn((void *)(unsigned long)address, src, length);
	if (!ret && code && flush_icache_fn)
		flush_icache_fn(address, address + length);
	return ret;
}

static unsigned long cahook_lookup_kernel_symbol(const char *name)
{
	if (!lookup_name_fn || !name || !name[0])
		return 0;
	return lookup_name_fn(name);
}

static int cahook_kernel_read(void *dst, unsigned long address, u32 length)
{
	if (!dst || !length)
		return -EINVAL;
	return safe_read(dst, (u32)address, length);
}

/*
 * Guarded code patch for trusted in-kernel callers (plugins). Reuses the same
 * probe_kernel_write + rlx_flush_icache_range path the ioctl uses, but without
 * the per-fd range grants, so kernel callers can NOP/replace instructions in a
 * loaded module they target. Requires the core to be loaded write_enable=1.
 */
static int cahook_kernel_patch(unsigned long address, const void *src, u32 length)
{
	if (!write_enable)
		return -EPERM;
	if (!src || !length)
		return -EINVAL;
	return safe_write((u32)address, src, length, true);
}

/*
 * Guarded data write for trusted in-kernel callers. Same probe_kernel_write path
 * as patch() but without the I-cache flush, for writing data variables (not
 * code) in a targeted module. Requires the core to be loaded write_enable=1.
 */
static int cahook_kernel_write(unsigned long address, const void *src, u32 length)
{
	if (!write_enable)
		return -EPERM;
	if (!src || !length)
		return -EINVAL;
	return safe_write((u32)address, src, length, false);
}

/*
 * Bounded pattern scan across kernel memory so a caller never hand-rolls one.
 * Reads the [start, start+length) window in overlapping chunks (overlap keeps a
 * match that straddles a chunk boundary from being missed). A NULL mask means an
 * exact match; otherwise each byte is compared under mask[j]. Returns the address
 * of the first match, or 0 if none / on a read fault.
 */
static unsigned long cahook_kernel_search(unsigned long start, u32 length,
				   const void *pattern, const void *mask,
				   u32 pattern_len)
{
	const u8 *pat = pattern;
	const u8 *msk = mask;
	u8 buf[512];
	u32 pos = 0;

	if (!pattern || !pattern_len || pattern_len > sizeof(buf) ||
	    length < pattern_len)
		return 0;

	while (pos + pattern_len <= length) {
		u32 remain = length - pos;
		u32 chunk = remain < sizeof(buf) ? remain : (u32)sizeof(buf);
		u32 i;

		if (safe_read(buf, (u32)(start + pos), chunk))
			return 0;
		for (i = 0; i + pattern_len <= chunk; i++) {
			u32 j;

			for (j = 0; j < pattern_len; j++) {
				u8 b = msk ? (buf[i + j] & msk[j]) : buf[i + j];
				u8 p = msk ? (pat[j] & msk[j]) : pat[j];

				if (b != p)
					break;
			}
			if (j == pattern_len)
				return start + pos + i;
		}
		if (chunk < pattern_len)
			break;
		pos += chunk - (pattern_len - 1);
	}
	return 0;
}

static bool range_contains(const struct cahook_range *range, u32 address,
			   u32 length, u32 flags)
{
	u64 end = (u64)address + length;
	u64 range_end = (u64)range->start + range->length;

	return range->used && (range->flags & flags) == flags &&
	       address >= range->start && end <= range_end && end > address;
}

static bool write_allowed(const struct cahook_file_ctx *ctx, u32 address,
			  u32 length, u32 flags)
{
	int i;

	if (!ctx)
		return false;
	for (i = 0; i < CAHOOK_MAX_RANGES; i++)
		if (range_contains(&ctx->ranges[i], address, length, flags))
			return true;
	return false;
}

/* Writes must land entirely within a single loaded module that isn't us */
static bool range_in_foreign_module(u32 address, u32 length)
{
	struct module *first;
	struct module *last;
	unsigned long end;

	if (!module_address_fn || !valid_kernel_address(address, length))
		return false;
	end = (unsigned long)address + length - 1;
	preempt_disable();
	first = module_address_fn(address);
	last = module_address_fn(end);
	preempt_enable();
	return first && first == last && first != THIS_MODULE;
}

static int add_allowed_range(struct cahook_file_ctx *ctx, u32 address,
			     u32 length, u32 flags)
{
	int i;

	if (!ctx || !valid_kernel_address(address, length) || length > 4096)
		return -EINVAL;
	if (!(flags & CAHOOK_RANGE_WRITE) ||
	    flags & ~(CAHOOK_RANGE_WRITE | CAHOOK_RANGE_CODE))
		return -EINVAL;
	if (!range_in_foreign_module(address, length))
		return -EPERM;

	for (i = 0; i < CAHOOK_MAX_RANGES; i++) {
		if (!ctx->ranges[i].used) {
			ctx->ranges[i].start = address;
			ctx->ranges[i].length = length;
			ctx->ranges[i].flags = flags;
			ctx->ranges[i].used = true;
			return 0;
		}
	}
	return -ENOSPC;
}

static bool scfg_value_write(enum cahook_scfg_value_type type, u32 value,
			     u32 length, void *buffer)
{
	u8 byte_value;

	if (!buffer)
		return false;

	switch (type) {
	case CAHOOK_SCFG_VALUE_U8:
		if (length >= sizeof(value)) {
			memcpy(buffer, &value, sizeof(value));
			return true;
		}
		if (length >= sizeof(byte_value)) {
			byte_value = (u8)value;
			memcpy(buffer, &byte_value, sizeof(byte_value));
			return true;
		}
		return false;
	case CAHOOK_SCFG_VALUE_U32:
		if (length < sizeof(value))
			return false;
		memcpy(buffer, &value, sizeof(value));
		return true;
	default:
		return false;
	}
}

static bool scfg_key_name_valid(const char *name)
{
	return name && name[0] &&
	       strnlen(name, CAHOOK_NAME_MAX) < CAHOOK_NAME_MAX;
}

static bool sdk_rule_name_valid(const char *name)
{
	return name && name[0] &&
	       strnlen(name, CAHOOK_SDK_RULE_NAME_MAX) <
		       CAHOOK_SDK_RULE_NAME_MAX;
}

static u32 module_state_event(unsigned long state)
{
	switch (state) {
	case MODULE_STATE_COMING:
		return CAHOOK_MODULE_EVENT_COMING;
	case MODULE_STATE_LIVE:
		return CAHOOK_MODULE_EVENT_LIVE;
	case MODULE_STATE_GOING:
		return CAHOOK_MODULE_EVENT_GOING;
	default:
		return 0;
	}
}

static const char *module_state_name(unsigned long state)
{
	switch (state) {
	case MODULE_STATE_COMING:
		return "coming";
	case MODULE_STATE_LIVE:
		return "live";
	case MODULE_STATE_GOING:
		return "going";
	default:
		return "other";
	}
}

static void fill_module_view(struct cahook_module_view *view,
			     struct module *module, unsigned long state)
{
	memset(view, 0, sizeof(*view));
	view->name = module->name;
	view->state = state;
	view->event = module_state_event(state);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 5, 0)
	view->core_base = (unsigned long)module->core_layout.base;
	view->core_size = module->core_layout.size;
	view->core_text_size = module->core_layout.text_size;
	view->init_base = (unsigned long)module->init_layout.base;
	view->init_size = module->init_layout.size;
	view->init_text_size = module->init_layout.text_size;
#else
	view->core_base = (unsigned long)module->module_core;
	view->core_size = module->core_size;
	view->core_text_size = module->core_text_size;
	view->init_base = (unsigned long)module->module_init;
	view->init_size = module->init_size;
	view->init_text_size = module->init_text_size;
#endif
}

static int cahook_module_notify(struct notifier_block *nb,
				unsigned long state, void *data)
{
	struct cahook_module_watch_call calls[CAHOOK_MAX_MODULE_NOTIFY_CALLS];
	struct cahook_module_view view;
	struct module *module = data;
	u32 event = module_state_event(state);
	int count = 0;
	int i;

	(void)nb;
	if (!module || !event)
		return NOTIFY_DONE;

	fill_module_view(&view, module, state);

	mutex_lock(&cahook_lock);
	for (i = 0; i < CAHOOK_MAX_MODULE_WATCHES; i++) {
		struct cahook_module_watch_record *record =
			&module_watch_records[i];

		if (!record->active || !(record->event_mask & event) ||
		    strcmp(record->module_name, module->name))
			continue;
		if (count >= CAHOOK_MAX_MODULE_NOTIFY_CALLS)
			continue;
		memset(&calls[count], 0, sizeof(calls[count]));
		calls[count].registration_id = record->registration_id;
		strlcpy(calls[count].owner, record->owner,
			sizeof(calls[count].owner));
		calls[count].callback = record->callback;
		calls[count].context = record->context;
		calls[count].log = record->log_count < record->log_limit;
		if (calls[count].log)
			record->log_count++;
		count++;
	}
	mutex_unlock(&cahook_lock);

	for (i = 0; i < count; i++) {
		int ret;

		if (calls[i].log)
			cahook_dbg("cahook: module watch id=%u owner=%s target=%s state=%s core=%08lx/%u init=%08lx/%u\n",
				calls[i].registration_id, calls[i].owner,
				view.name, module_state_name(state),
				view.core_base, view.core_size,
				view.init_base, view.init_size);
		ret = calls[i].callback(&view, calls[i].context);
		if (ret)
			cahook_warn("cahook: module watch id=%u owner=%s target=%s state=%s ret=%d\n",
				calls[i].registration_id, calls[i].owner,
				view.name, module_state_name(state), ret);
	}
	return count ? NOTIFY_OK : NOTIFY_DONE;
}

static struct notifier_block cahook_module_notifier = {
	.notifier_call = cahook_module_notify,
};

static u16 load_le16(const u8 *data)
{
	return (u16)data[0] | ((u16)data[1] << 8);
}

static void store_le16(u8 *data, u16 value)
{
	data[0] = value & 0xffU;
	data[1] = (value >> 8) & 0xffU;
}

static int packet_read_header(u8 *header, const u8 *packet)
{
	u32 address = (u32)(unsigned long)packet;

	if (!packet)
		return -EINVAL;
	if (probe_read_fn && valid_kernel_address(address, 4))
		return probe_read_fn(header, packet, 4);
	memcpy(header, packet, 4);
	return 0;
}

static int cahook_scfg_read_hook(u32 device_id, const char *config_id,
				 u32 length, void *buffer)
{
	enum cahook_scfg_value_type type = CAHOOK_SCFG_VALUE_U32;
	char log_owner[CAHOOK_NAME_MAX] = { 0 };
	char log_name[CAHOOK_NAME_MAX] = { 0 };
	unsigned long flags;
	bool log_allowed = false;
	bool found = false;
	u32 value = 0;
	int ret;
	int i;

	ret = scfg_original_read(device_id, config_id, length, buffer);
	if (!ret)
		return 0;
	if (!config_id || !buffer)
		return ret;

	spin_lock_irqsave(&cahook_scfg_lock, flags);
	for (i = 0; i < CAHOOK_MAX_SCFG_KEYS; i++) {
		if (!scfg_records[i].active ||
		    strcmp(scfg_records[i].name, config_id))
			continue;

		type = scfg_records[i].type;
		value = scfg_records[i].value;
		found = true;
		if (scfg_records[i].log_limit &&
		    scfg_records[i].log_count < scfg_records[i].log_limit) {
			scfg_records[i].log_count++;
			log_allowed = true;
			strlcpy(log_owner, scfg_records[i].owner,
				sizeof(log_owner));
			strlcpy(log_name, scfg_records[i].name,
				sizeof(log_name));
		}
		break;
	}
	spin_unlock_irqrestore(&cahook_scfg_lock, flags);

	if (!found)
		return ret;
	if (!scfg_value_write(type, value, length, buffer)) {
		if (log_allowed)
			cahook_warn("cahook: SCFG virtual key owner=%s key=%s length=%u unsupported ret=%d\n",
				log_owner, log_name, length, ret);
		return ret;
	}

	if (log_allowed)
		cahook_dbg("cahook: SCFG virtual key owner=%s key=%s value=%08x length=%u\n",
			log_owner, log_name, value, length);
	return 0;
}

/*
 * True when an SDK api name starts with any comma-separated prefix in
 * sdk_log_mute. Keeps high-frequency pollers (LED-activity ca_eth_port_stats_get,
 * alm-heartbeat cap_mdio_read) out of the per-dispatch debug log so they do not
 * bury other debug output on the serial console at high log levels.
 */
static bool sdk_name_muted(const char *name)
{
	const char *p = sdk_log_mute;

	if (!p || !*p)
		return false;
	while (*p) {
		const char *comma = strchr(p, ',');
		size_t tlen = comma ? (size_t)(comma - p) : strlen(p);

		if (tlen && !strncmp(name, p, tlen))
			return true;
		if (!comma)
			break;
		p = comma + 1;
	}
	return false;
}

static int cahook_sdk_cb_hook(u8 *packet)
{
	struct cahook_sdk_dispatch dispatch = { 0 };
	cahook_sdk_handler_fn handler = NULL;
	char owner[CAHOOK_NAME_MAX] = { 0 };
	char name[CAHOOK_SDK_RULE_NAME_MAX] = { 0 };
	unsigned long flags;
	bool log_allowed = false;
	bool found = false;
	u8 header[4];
	u16 slot;
	u16 payload_len;
	void *context = NULL;
	u16 old_slot;
	int ret;
	int i;

	if (!sdk_original_cb)
		return -ENOSYS;
	ret = packet_read_header(header, packet);
	if (ret)
		return sdk_original_cb(packet);

	slot = load_le16(header);
	payload_len = load_le16(header + 2);

	spin_lock_irqsave(&cahook_sdk_lock, flags);
	for (i = 0; i < CAHOOK_MAX_SDK_RULES; i++) {
		if (!sdk_records[i].active ||
		    sdk_records[i].client_slot != slot)
			continue;

		dispatch.client_slot = sdk_records[i].client_slot;
		dispatch.platform_slot = sdk_records[i].platform_slot;
		dispatch.payload_len = sdk_records[i].payload_len;
		dispatch.name = name;
		handler = sdk_records[i].handler;
		context = sdk_records[i].context;
		found = true;
		strlcpy(owner, sdk_records[i].owner, sizeof(owner));
		strlcpy(name, sdk_records[i].name, sizeof(name));
		if (sdk_records[i].log_limit &&
		    sdk_records[i].log_count < sdk_records[i].log_limit) {
			sdk_records[i].log_count++;
			log_allowed = true;
		}
		break;
	}
	spin_unlock_irqrestore(&cahook_sdk_lock, flags);

	if (!found)
		return sdk_original_cb(packet);
	if (payload_len != dispatch.payload_len) {
		cahook_warn("cahook: SDK bridge reject owner=%s api=%s client_slot=%u len=%u expected=%u\n",
			owner, name, slot, payload_len, dispatch.payload_len);
		return 2;
	}

	if (log_allowed && !sdk_name_muted(name))
		cahook_dbg("cahook: SDK bridge owner=%s api=%s client_slot=%u platform_slot=%u len=%u handler=%u\n",
			owner, name, dispatch.client_slot,
			dispatch.platform_slot, payload_len, handler != NULL);

	if (handler)
		return handler(&dispatch, packet, payload_len, context);

	old_slot = load_le16(packet);
	store_le16(packet, dispatch.platform_slot);
	ret = sdk_original_cb(packet);
	store_le16(packet, old_slot);
	return ret;
}

static int cahook_sdk_call_platform(u16 platform_slot, u16 platform_payload_len,
			     u8 *packet)
{
	u16 old_payload_len;
	u16 old_slot;
	int ret;

	if (!sdk_original_cb || !packet)
		return -ENOSYS;

	old_slot = load_le16(packet);
	old_payload_len = load_le16(packet + 2);
	store_le16(packet, platform_slot);
	store_le16(packet + 2, platform_payload_len);
	ret = sdk_original_cb(packet);
	store_le16(packet, old_slot);
	store_le16(packet + 2, old_payload_len);
	return ret;
}

static bool ctx_can_write(struct cahook_file_ctx *ctx)
{
	return write_enable && ctx && ctx->unlocked;
}

/* --- MMIO safety profiles ---
 * Each profile whitelists a narrow set of physical registers.
 * Anything not listed here is rejected with -EPERM. */

/*
 * MMIO is a pass-through service: the framework maps and executes what a plugin
 * asks for. The former per-profile register whitelist (profile_mmio_*_allowed)
 * was removed -- plugins now own their register windows and reach them through
 * mmio_map()/cahook_mmio_r32()/w32() or the one-off mmio_read32/mmio_rmw32
 * helpers. valid_kernel_address() still guards kernel-memory read/patch; MMIO
 * physical access is only gated by write_enable (the global unlock).
 */
static int cahook_mmio_map(u32 physical, u32 size, struct cahook_mmio_win *out)
{
	void __iomem *mapped;

	if (!out || !size)
		return -EINVAL;
	mapped = ioremap(physical, size);
	if (!mapped)
		return -ENOMEM;
	out->va = mapped;
	out->physical = physical;
	out->size = size;
	return 0;
}

static void cahook_mmio_unmap(struct cahook_mmio_win *win)
{
	if (win && win->va) {
		iounmap(win->va);
		win->va = NULL;
		win->size = 0;
	}
}

static int mmio_read32(u32 physical, u32 *value)
{
	void __iomem *mapped;

	mapped = ioremap(physical, sizeof(u32));
	if (!mapped)
		return -ENOMEM;
	*value = readl(mapped);
	iounmap(mapped);
	return 0;
}

static int mmio_rmw32(u32 physical, u32 mask, u32 value,
		      u32 *old_value, u32 *new_value)
{
	void __iomem *mapped;
	unsigned long irq_flags;

	mapped = ioremap(physical, sizeof(u32));
	if (!mapped)
		return -ENOMEM;

	local_irq_save(irq_flags);
	*old_value = readl(mapped);
	*new_value = (*old_value & ~mask) | (value & mask);
	writel(*new_value, mapped);
	(void)readl(mapped);
	local_irq_restore(irq_flags);
	iounmap(mapped);
	return 0;
}

static int cahook_mmio_read32_kernel(u32 physical, u32 *value)
{
	if (!value)
		return -EINVAL;
	return mmio_read32(physical, value);
}

static int cahook_mmio_rmw32_kernel(u32 physical, u32 mask, u32 value,
			     u32 *old_value, u32 *new_value)
{
	if (!write_enable || !old_value || !new_value)
		return -EPERM;
	return mmio_rmw32(physical, mask, value, old_value, new_value);
}

static int cahook_mmio_rmw_batch_kernel(struct cahook_mmio_rmw_op *operations,
				 u32 count)
{
	void __iomem *mapped[CAHOOK_MMIO_BATCH_MAX] = { 0 };
	unsigned long irq_flags;
	u32 index;
	int ret = 0;

	if (!write_enable || !operations || !count ||
	    count > CAHOOK_MMIO_BATCH_MAX)
		return -EPERM;

	for (index = 0; index < count; index++) {
		mapped[index] = ioremap(operations[index].physical, sizeof(u32));
		if (!mapped[index]) {
			ret = -ENOMEM;
			goto out;
		}
	}

	local_irq_save(irq_flags);
	for (index = 0; index < count; index++) {
		operations[index].old_value = readl(mapped[index]);
		operations[index].new_value =
			(operations[index].old_value & ~operations[index].mask) |
			(operations[index].value & operations[index].mask);
		writel(operations[index].new_value, mapped[index]);
	}
	for (index = 0; index < count; index++)
		(void)readl(mapped[index]);
	local_irq_restore(irq_flags);

out:
	for (index = 0; index < count; index++)
		if (mapped[index])
			iounmap(mapped[index]);
	return ret;
}

/* Can this instruction be safely moved into a trampoline?
 * Reject anything PC-relative: branches, jumps, cop branch-on-condition. */
static bool mips_relocation_safe(u32 instruction)
{
	u32 opcode = instruction >> 26;
	u32 rs;
	u32 funct;

	switch (opcode) {
	case 0x01: /* REGIMM (bltz/bgez) */
	case 0x02: /* j */
	case 0x03: /* jal */
	case 0x04: /* beq */
	case 0x05: /* bne */
	case 0x06: /* blez */
	case 0x07: /* bgtz */
	case 0x14: /* beql */
	case 0x15: /* bnel */
	case 0x16: /* blezl */
	case 0x17: /* bgtzl */
		return false;
	case 0x00: /* SPECIAL */
		funct = instruction & 0x3fU;
		return funct != 0x08U /* jr */ && funct != 0x09U /* jalr */;
	case 0x10: /* COP0 */
	case 0x11: /* COP1 */
	case 0x12: /* COP2 */
	case 0x13: /* COP3 */
		rs = (instruction >> 21) & 0x1fU;
		return rs != 0x08U; /* bc1f/bc1t */
	default:
		return true;
	}
}

static u32 mips_lui(u32 reg, u32 value)
{
	return (MIPS_OP_LUI << 26) | (reg << 16) | ((value >> 16) & 0xffffU);
}

static u32 mips_ori(u32 dst, u32 src, u32 value)
{
	return (MIPS_OP_ORI << 26) | (src << 21) | (dst << 16) |
	       (value & 0xffffU);
}

static u32 mips_jr(u32 reg)
{
	return (reg << 21) | MIPS_FUNCT_JR;
}

static bool mips_j_reachable(u32 source, u32 target)
{
	return ((source + 4) & 0xf0000000U) == (target & 0xf0000000U);
}

static u32 mips_j(u32 address)
{
	return (MIPS_OP_J << 26) | ((address >> 2) & 0x03ffffffU);
}

static int hook_install_locked(u32 target, u32 replacement,
			       void **original_out, u32 *id_out)
{
	struct cahook_hook_record *record = NULL;
	u32 patch[CAHOOK_HOOK_WORDS];
	u32 trampoline[CAHOOK_TRAMP_WORDS] = { 0 };
	u32 continuation;
	u32 trampoline_addr;
	unsigned long irq_flags;
	int i;
	int ret;

	if (!write_enable || !flush_icache_fn || !probe_write_fn)
		return -EPERM;
	if (!valid_kernel_address(target, sizeof(patch)) ||
	    !valid_kernel_address(replacement, 4))
		return -EINVAL;
	if (!range_in_foreign_module(target, sizeof(patch)))
		return -EPERM;

	for (i = 0; i < CAHOOK_MAX_HOOKS; i++) {
		if (hooks[i].active && hooks[i].target == target)
			return -EEXIST;
		if (!hooks[i].active && !record)
			record = &hooks[i];
	}
	if (!record)
		return -ENOSPC;

	ret = safe_read(record->original, target, sizeof(record->original));
	if (ret)
		return ret;
	for (i = 0; i < CAHOOK_HOOK_WORDS; i++)
		if (!mips_relocation_safe(record->original[i]))
			return -EOPNOTSUPP;

	trampoline_addr = (u32)(unsigned long)&cahook_trampoline_area[
		(record - hooks) * CAHOOK_TRAMP_WORDS];
	continuation = target + sizeof(patch);
	if (!mips_j_reachable(trampoline_addr + 6 * sizeof(u32),
			      continuation))
		return -ERANGE;

	/* Trampoline layout:
	 *   [0-1] restore $t9 = target (MIPS PIC call convention)
	 *   [2-5] relocated original prologue (4 instructions)
	 *   [6]   j continuation (target + 16)
	 *   [7]   delay slot */
	trampoline[0] = mips_lui(MIPS_REG_T9, target);
	trampoline[1] = mips_ori(MIPS_REG_T9, MIPS_REG_T9, target);
	memcpy(&trampoline[2], record->original, sizeof(record->original));
	trampoline[6] = mips_j(continuation);
	trampoline[7] = 0; /* delay slot */

	/* Patch at target: lui/ori $t9,replacement; jr $t9; nop */
	patch[0] = mips_lui(MIPS_REG_T9, replacement);
	patch[1] = mips_ori(MIPS_REG_T9, MIPS_REG_T9, replacement);
	patch[2] = mips_jr(MIPS_REG_T9);
	patch[3] = 0; /* delay slot */

	preempt_disable();
	local_irq_save(irq_flags);
	ret = safe_write(trampoline_addr, trampoline, sizeof(trampoline), true);
	if (!ret) {
		/*
		 * Publish the callable trampoline before redirecting the target.
		 * The target is still unpatched, so no replacement can race into
		 * the original-function pointer before this store completes.
		 */
		*original_out = (void *)(unsigned long)trampoline_addr;
		ret = safe_write(target, patch, sizeof(patch), true);
	}
	local_irq_restore(irq_flags);
	preempt_enable();
	if (sync_sched_fn)
		sync_sched_fn();
	if (ret) {
		*original_out = NULL;
		return ret;
	}

	record->id = next_record_id++;
	record->target = target;
	record->replacement = replacement;
	record->trampoline = trampoline_addr;
	record->active = true;
	*id_out = record->id;
	return 0;
}

static int hook_remove_locked(u32 id)
{
	struct cahook_hook_record *record = NULL;
	u32 zeros[CAHOOK_TRAMP_WORDS] = { 0 };
	unsigned long irq_flags;
	int i;
	int ret;

	for (i = 0; i < CAHOOK_MAX_HOOKS; i++)
		if (hooks[i].active && hooks[i].id == id) {
			record = &hooks[i];
			break;
		}
	if (!record)
		return -ENOENT;

	if (sync_sched_fn)
		sync_sched_fn();
	preempt_disable();
	local_irq_save(irq_flags);
	ret = safe_write(record->target, record->original,
			 sizeof(record->original), true);
	if (!ret)
		(void)safe_write(record->trampoline, zeros, sizeof(zeros), true);
	local_irq_restore(irq_flags);
	preempt_enable();
	if (sync_sched_fn)
		sync_sched_fn();
	if (!ret)
		memset(record, 0, sizeof(*record));
	return ret;
}

static int cahook_hook_install_kernel(const char *target_name, void *replacement,
			       void **original, u32 *hook_id)
{
	unsigned long target;

	if (!target_name || !replacement || !original || !hook_id)
		return -EINVAL;
	target = cahook_lookup_kernel_symbol(target_name);
	if (!target)
		return -ENOENT;
	return cahook_hook_install_address_kernel(target, replacement, original,
						  hook_id);
}

static int cahook_hook_install_address_kernel(unsigned long target, void *replacement,
				       void **original, u32 *hook_id)
{
	int ret;

	if (!target || !replacement || !original || !hook_id)
		return -EINVAL;
	mutex_lock(&cahook_lock);
	ret = hook_install_locked((u32)target, (u32)(unsigned long)replacement,
				  original, hook_id);
	mutex_unlock(&cahook_lock);
	return ret;
}

static int cahook_hook_remove_kernel(u32 hook_id)
{
	int ret;

	mutex_lock(&cahook_lock);
	ret = hook_remove_locked(hook_id);
	mutex_unlock(&cahook_lock);
	return ret;
}

static int scfg_ensure_hook_locked(void)
{
	unsigned long target;
	int ret;

	if (scfg_hook_id)
		return 0;
	target = cahook_lookup_kernel_symbol("ca_scfg_read");
	if (!target)
		return -ENOENT;

	ret = hook_install_locked((u32)target,
				  (u32)(unsigned long)cahook_scfg_read_hook,
				  (void **)&scfg_original_read, &scfg_hook_id);
	if (ret) {
		scfg_original_read = NULL;
		scfg_hook_id = 0;
		return ret;
	}

	cahook_dbg("cahook: SCFG extension hooked ca_scfg_read hook=%u\n",
		scfg_hook_id);
	return 0;
}

static bool scfg_type_valid(enum cahook_scfg_value_type type)
{
	return type == CAHOOK_SCFG_VALUE_U8 ||
	       type == CAHOOK_SCFG_VALUE_U32;
}

static int cahook_scfg_register_keys(const char *owner,
			      const struct cahook_scfg_key *keys, u32 count,
			      u32 log_limit, u32 *registration_id)
{
	unsigned long flags;
	u32 free_slots = 0;
	u32 reg_id = 0;
	int ret = 0;
	int i;
	int j;

	if (!registration_id || !keys || !count ||
	    count > CAHOOK_MAX_SCFG_KEYS || !scfg_key_name_valid(owner))
		return -EINVAL;
	for (i = 0; i < count; i++) {
		if (!scfg_key_name_valid(keys[i].name) ||
		    !scfg_type_valid(keys[i].type))
			return -EINVAL;
		for (j = i + 1; j < count; j++)
			if (keys[j].name && !strcmp(keys[i].name, keys[j].name))
				return -EEXIST;
	}

	mutex_lock(&cahook_lock);
	spin_lock_irqsave(&cahook_scfg_lock, flags);
	for (i = 0; i < CAHOOK_MAX_SCFG_KEYS; i++) {
		if (!scfg_records[i].active) {
			free_slots++;
			continue;
		}
		for (j = 0; j < count; j++) {
			if (!strcmp(scfg_records[i].name, keys[j].name)) {
				ret = -EEXIST;
				break;
			}
		}
		if (ret)
			break;
	}
	if (!ret && free_slots < count)
		ret = -ENOSPC;
	spin_unlock_irqrestore(&cahook_scfg_lock, flags);
	if (ret)
		goto out;

	ret = scfg_ensure_hook_locked();
	if (ret)
		goto out;

	reg_id = next_record_id++;
	spin_lock_irqsave(&cahook_scfg_lock, flags);
	for (i = 0, j = 0; i < CAHOOK_MAX_SCFG_KEYS && j < count; i++) {
		if (scfg_records[i].active)
			continue;
		scfg_records[i].registration_id = reg_id;
		strlcpy(scfg_records[i].owner, owner,
			sizeof(scfg_records[i].owner));
		strlcpy(scfg_records[i].name, keys[j].name,
			sizeof(scfg_records[i].name));
		scfg_records[i].type = keys[j].type;
		scfg_records[i].value = keys[j].value;
		scfg_records[i].log_limit = log_limit;
		scfg_records[i].log_count = 0;
		scfg_records[i].active = true;
		j++;
	}
	spin_unlock_irqrestore(&cahook_scfg_lock, flags);
	*registration_id = reg_id;
	cahook_dbg("cahook: SCFG registered owner=%s registration=%u keys=%u\n",
		owner, reg_id, count);

out:
	mutex_unlock(&cahook_lock);
	return ret;
}

static int cahook_scfg_unregister_keys(u32 registration_id)
{
	unsigned long flags;
	bool active_left = false;
	u32 removed = 0;
	int ret = 0;
	int i;

	if (!registration_id)
		return -EINVAL;

	mutex_lock(&cahook_lock);
	spin_lock_irqsave(&cahook_scfg_lock, flags);
	for (i = 0; i < CAHOOK_MAX_SCFG_KEYS; i++) {
		if (!scfg_records[i].active)
			continue;
		if (scfg_records[i].registration_id == registration_id) {
			memset(&scfg_records[i], 0, sizeof(scfg_records[i]));
			removed++;
			continue;
		}
		active_left = true;
	}
	spin_unlock_irqrestore(&cahook_scfg_lock, flags);

	if (!removed) {
		ret = -ENOENT;
		goto out;
	}

	if (!active_left && scfg_hook_id) {
		ret = hook_remove_locked(scfg_hook_id);
		if (!ret) {
			cahook_dbg("cahook: SCFG extension unhooked ca_scfg_read hook=%u\n",
				scfg_hook_id);
			scfg_hook_id = 0;
			scfg_original_read = NULL;
		} else {
			cahook_warn("cahook: SCFG extension unhook failed hook=%u ret=%d\n",
				scfg_hook_id, ret);
		}
	}
	cahook_dbg("cahook: SCFG unregistered registration=%u keys=%u\n",
		registration_id, removed);

out:
	mutex_unlock(&cahook_lock);
	return ret;
}

static int cahook_scfg_read_value(const char *key, u32 length, void *buffer)
{
	scfg_read_fn_t reader;
	unsigned long target;

	if (!scfg_key_name_valid(key) || !buffer || !length)
		return -EINVAL;
	target = cahook_lookup_kernel_symbol("ca_scfg_read");
	if (!target)
		return -ENOENT;
	reader = (scfg_read_fn_t)target;
	return reader(0, key, length, buffer);
}

static int cahook_scfg_read_u8(const char *key, u8 *value)
{
	return cahook_scfg_read_value(key, sizeof(*value), value);
}

static int cahook_scfg_read_u32(const char *key, u32 *value)
{
	return cahook_scfg_read_value(key, sizeof(*value), value);
}

static int sdk_ensure_hook_locked(unsigned long target)
{
	int ret;

	if (!target)
		target = sdk_cb_addr;
	if (!target)
		return -EINVAL;
	if (sdk_hook_id)
		return sdk_hook_target == (u32)target ? 0 : -EBUSY;

	ret = hook_install_locked((u32)target,
				  (u32)(unsigned long)cahook_sdk_cb_hook,
				  (void **)&sdk_original_cb, &sdk_hook_id);
	if (ret) {
		sdk_original_cb = NULL;
		sdk_hook_id = 0;
		sdk_hook_target = 0;
		return ret;
	}

	sdk_hook_target = (u32)target;
	cahook_dbg("cahook: SDK bridge hooked ca_sdk_kern_api_cb target=%08x hook=%u\n",
		sdk_hook_target, sdk_hook_id);
	return 0;
}

static int sdk_add_rules_locked(const char *owner,
				const struct cahook_sdk_rule *rules, u32 count,
				u32 log_limit, u32 *registration_id)
{
	unsigned long flags;
	u32 free_slots = 0;
	u32 reg_id;
	int ret = 0;
	int i;
	int j;

	if (!registration_id || !rules || !count ||
	    count > CAHOOK_MAX_SDK_RULES || !scfg_key_name_valid(owner))
		return -EINVAL;
	for (i = 0; i < count; i++) {
		if (!rules[i].client_slot || !rules[i].platform_slot ||
		    !rules[i].payload_len || !sdk_rule_name_valid(rules[i].name))
			return -EINVAL;
		for (j = i + 1; j < count; j++)
			if (rules[i].client_slot == rules[j].client_slot)
				return -EEXIST;
	}

	spin_lock_irqsave(&cahook_sdk_lock, flags);
	for (i = 0; i < CAHOOK_MAX_SDK_RULES; i++) {
		if (!sdk_records[i].active) {
			free_slots++;
			continue;
		}
		for (j = 0; j < count; j++) {
			if (sdk_records[i].client_slot ==
			    rules[j].client_slot) {
				ret = -EEXIST;
				break;
			}
		}
		if (ret)
			break;
	}
	if (!ret && free_slots < count)
		ret = -ENOSPC;
	spin_unlock_irqrestore(&cahook_sdk_lock, flags);
	if (ret)
		return ret;

	reg_id = next_record_id++;
	spin_lock_irqsave(&cahook_sdk_lock, flags);
	for (i = 0, j = 0; i < CAHOOK_MAX_SDK_RULES && j < count; i++) {
		if (sdk_records[i].active)
			continue;
		sdk_records[i].registration_id = reg_id;
		strlcpy(sdk_records[i].owner, owner,
			sizeof(sdk_records[i].owner));
		strlcpy(sdk_records[i].name, rules[j].name,
			sizeof(sdk_records[i].name));
		sdk_records[i].client_slot = rules[j].client_slot;
		sdk_records[i].platform_slot = rules[j].platform_slot;
		sdk_records[i].payload_len = rules[j].payload_len;
		sdk_records[i].log_limit = log_limit;
		sdk_records[i].log_count = 0;
		sdk_records[i].handler = rules[j].handler;
		sdk_records[i].context = rules[j].context;
		sdk_records[i].active = true;
		j++;
	}
	spin_unlock_irqrestore(&cahook_sdk_lock, flags);

	*registration_id = reg_id;
	cahook_dbg("cahook: SDK bridge registered owner=%s registration=%u rules=%u\n",
		owner, reg_id, count);
	return 0;
}

static int scfg_sdk_bridge_ensure_locked(unsigned long target)
{
	static const struct cahook_sdk_rule rule = {
		.client_slot = CAHOOK_SCFG_SDK_CLIENT_SLOT,
		.platform_slot = CAHOOK_SCFG_SDK_PLATFORM_SLOT,
		.payload_len = CAHOOK_SCFG_SDK_PAYLOAD_LEN,
		.name = "ca_scfg_read",
	};
	int ret;

	if (!scfg_sdk_bridge_enable || scfg_sdk_registration_id)
		return 0;

	ret = sdk_ensure_hook_locked(target);
	if (ret)
		return ret;
	ret = sdk_add_rules_locked("cahook-scfg", &rule, 1, 32,
				   &scfg_sdk_registration_id);
	if (ret)
		return ret;

	cahook_dbg("cahook: SCFG SDK bridge active client_slot=%u platform_slot=%u payload=%u\n",
		CAHOOK_SCFG_SDK_CLIENT_SLOT, CAHOOK_SCFG_SDK_PLATFORM_SLOT,
		CAHOOK_SCFG_SDK_PAYLOAD_LEN);
	return 0;
}

static int cahook_scfg_enable_sdk_bridge(unsigned long target)
{
	int ret;

	mutex_lock(&cahook_lock);
	ret = scfg_sdk_bridge_ensure_locked(target);
	mutex_unlock(&cahook_lock);
	return ret;
}

static int cahook_sdk_register_rules(const char *owner, unsigned long target,
			      const struct cahook_sdk_rule *rules, u32 count,
			      u32 log_limit, u32 *registration_id)
{
	int ret;

	mutex_lock(&cahook_lock);
	ret = sdk_ensure_hook_locked(target);
	if (!ret)
		ret = scfg_sdk_bridge_ensure_locked(target);
	if (!ret)
		ret = sdk_add_rules_locked(owner, rules, count, log_limit,
					   registration_id);
	mutex_unlock(&cahook_lock);
	return ret;
}

static int cahook_sdk_unregister_rules(u32 registration_id)
{
	unsigned long flags;
	bool active_left = false;
	u32 removed = 0;
	int ret = 0;
	int i;

	if (!registration_id || registration_id == scfg_sdk_registration_id)
		return -EINVAL;

	mutex_lock(&cahook_lock);
	spin_lock_irqsave(&cahook_sdk_lock, flags);
	for (i = 0; i < CAHOOK_MAX_SDK_RULES; i++) {
		if (!sdk_records[i].active)
			continue;
		if (sdk_records[i].registration_id == registration_id) {
			memset(&sdk_records[i], 0, sizeof(sdk_records[i]));
			removed++;
			continue;
		}
		active_left = true;
	}
	spin_unlock_irqrestore(&cahook_sdk_lock, flags);

	if (!removed) {
		ret = -ENOENT;
		goto out;
	}
	if (sync_sched_fn)
		sync_sched_fn();

	if (!active_left && sdk_hook_id) {
		ret = hook_remove_locked(sdk_hook_id);
		if (!ret) {
			cahook_dbg("cahook: SDK bridge unhooked hook=%u\n",
				sdk_hook_id);
			sdk_hook_id = 0;
			sdk_hook_target = 0;
			sdk_original_cb = NULL;
		} else {
			cahook_warn("cahook: SDK bridge unhook failed hook=%u ret=%d\n",
				sdk_hook_id, ret);
		}
	}
	cahook_dbg("cahook: SDK bridge unregistered registration=%u rules=%u\n",
		registration_id, removed);

out:
	mutex_unlock(&cahook_lock);
	return ret;
}

static bool module_watch_name_valid(const char *name)
{
	return name && name[0] &&
	       strnlen(name, MODULE_NAME_LEN) < MODULE_NAME_LEN;
}

static bool module_watches_active(void)
{
	int i;

	for (i = 0; i < CAHOOK_MAX_MODULE_WATCHES; i++)
		if (module_watch_records[i].active)
			return true;
	return false;
}

static int cahook_module_watch_register(const char *owner,
				 struct module *owner_module,
				 const char *module_name, u32 event_mask,
				 cahook_module_watch_fn callback,
				 void *context, u32 log_limit,
				 u32 *registration_id)
{
	struct cahook_module_watch_record *record = NULL;
	u32 valid_events = CAHOOK_MODULE_EVENT_COMING |
			   CAHOOK_MODULE_EVENT_LIVE |
			   CAHOOK_MODULE_EVENT_GOING;
	int ret = 0;
	int i;

	if (!registration_id || !callback || !scfg_key_name_valid(owner) ||
	    !module_watch_name_valid(module_name) ||
	    !(event_mask & valid_events) || event_mask & ~valid_events)
		return -EINVAL;

	mutex_lock(&cahook_lock);
	for (i = 0; i < CAHOOK_MAX_MODULE_WATCHES; i++) {
		if (module_watch_records[i].active &&
		    !strcmp(module_watch_records[i].owner, owner) &&
		    !strcmp(module_watch_records[i].module_name, module_name)) {
			ret = -EEXIST;
			goto out;
		}
		if (!module_watch_records[i].active && !record)
			record = &module_watch_records[i];
	}
	if (!record) {
		ret = -ENOSPC;
		goto out;
	}
	if (!module_notifier_active) {
		ret = register_module_notifier(&cahook_module_notifier);
		if (ret)
			goto out;
		module_notifier_active = true;
		cahook_dbg("cahook: module notifier registered\n");
	}

	record->registration_id = next_record_id++;
	strlcpy(record->owner, owner, sizeof(record->owner));
	strlcpy(record->module_name, module_name, sizeof(record->module_name));
	record->event_mask = event_mask;
	record->log_limit = log_limit;
	record->log_count = 0;
	record->callback = callback;
	record->context = context;
	record->owner_module = owner_module;
	record->active = true;
	*registration_id = record->registration_id;
	cahook_dbg("cahook: module watch registered owner=%s registration=%u target=%s events=%08x\n",
		owner, record->registration_id, module_name, event_mask);

out:
	mutex_unlock(&cahook_lock);
	return ret;
}

static int cahook_module_watch_unregister(u32 registration_id)
{
	int removed = 0;
	int ret = 0;
	int i;

	if (!registration_id)
		return -EINVAL;

	mutex_lock(&cahook_lock);
	for (i = 0; i < CAHOOK_MAX_MODULE_WATCHES; i++) {
		if (!module_watch_records[i].active ||
		    module_watch_records[i].registration_id != registration_id)
			continue;
		memset(&module_watch_records[i], 0,
		       sizeof(module_watch_records[i]));
		removed++;
	}
	if (!removed) {
		ret = -ENOENT;
		goto out;
	}
	if (module_notifier_active && !module_watches_active()) {
		unregister_module_notifier(&cahook_module_notifier);
		module_notifier_active = false;
		cahook_dbg("cahook: module notifier unregistered\n");
	}
	cahook_dbg("cahook: module watch unregistered registration=%u\n",
		registration_id);

out:
	mutex_unlock(&cahook_lock);
	return ret;
}

static int patch_apply_locked(struct cahook_file_ctx *ctx,
			      struct cahook_patch *request)
{
	struct cahook_patch_record *record = NULL;
	u32 address;
	int i;
	int ret;

	if (!request->length || request->length > CAHOOK_PATCH_MAX)
		return -EINVAL;
	if (request->name[0]) {
		unsigned long base = cahook_lookup_kernel_symbol(request->name);

		if (!base)
			return -ENOENT;
		address = (u32)base + request->offset;
	} else {
		address = request->address;
	}
	if (!write_allowed(ctx, address, request->length, CAHOOK_RANGE_WRITE))
		return -EPERM;

	for (i = 0; i < CAHOOK_MAX_PATCHES; i++)
		if (!patches[i].active && !record)
			record = &patches[i];
	if (!record)
		return -ENOSPC;

	ret = safe_read(record->original, address, request->length);
	if (ret)
		return ret;
	if (memcmp(record->original, request->expected, request->length))
		return -ESTALE;

	ret = safe_write(address, request->replacement, request->length,
			 write_allowed(ctx, address, request->length,
				       CAHOOK_RANGE_WRITE | CAHOOK_RANGE_CODE));
	if (ret)
		return ret;

	record->id = next_record_id++;
	record->address = address;
	record->length = request->length;
	record->code = write_allowed(ctx, address, request->length,
				     CAHOOK_RANGE_WRITE | CAHOOK_RANGE_CODE);
	record->active = true;
	request->id = record->id;
	request->address = address;
	memcpy(request->original, record->original, request->length);
	return 0;
}

static int patch_restore_locked(u32 id)
{
	struct cahook_patch_record *record = NULL;
	int i;
	int ret;

	for (i = 0; i < CAHOOK_MAX_PATCHES; i++)
		if (patches[i].active && patches[i].id == id) {
			record = &patches[i];
			break;
		}
	if (!record)
		return -ENOENT;

	ret = safe_write(record->address, record->original, record->length,
			 record->code);
	if (!ret)
		memset(record, 0, sizeof(*record));
	return ret;
}

static int cahook_open(struct inode *inode, struct file *file)
{
	struct cahook_file_ctx *ctx;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;
	file->private_data = ctx;
	return 0;
}

static int cahook_release(struct inode *inode, struct file *file)
{
	kfree(file->private_data);
	return 0;
}

static long cahook_ioctl(struct file *file, unsigned int command,
			 unsigned long argument)
{
	struct cahook_file_ctx *ctx = file->private_data;
	void __user *user = (void __user *)argument;
	long ret = 0;

	if (_IOC_TYPE(command) != CAHOOK_IOC_MAGIC)
		return -ENOTTY;

	mutex_lock(&cahook_lock);
	switch (command) {
	case CAHOOK_IOC_INFO: {
		struct cahook_info info = {
			.abi_version = CAHOOK_ABI_VERSION,
			.profile = profile,
			.write_enabled = write_enable,
			.resolver_ready = lookup_name_fn != NULL,
			.icache_ready = flush_icache_fn != NULL,
		};
		int i;

		for (i = 0; i < CAHOOK_MAX_HOOKS; i++)
			info.active_hooks += hooks[i].active;
		for (i = 0; i < CAHOOK_MAX_PATCHES; i++)
			info.active_patches += patches[i].active;
		if (copy_to_user(user, &info, sizeof(info)))
			ret = -EFAULT;
		break;
	}
	case CAHOOK_IOC_UNLOCK: {
		struct cahook_unlock request;

		if (copy_from_user(&request, user, sizeof(request))) {
			ret = -EFAULT;
			break;
		}
		if (!write_enable || request.token != CAHOOK_UNLOCK_TOKEN) {
			ret = -EPERM;
			break;
		}
		ctx->unlocked = true;
		break;
	}
	case CAHOOK_IOC_LOOKUP: {
		struct cahook_lookup request;
		unsigned long address;

		if (copy_from_user(&request, user, sizeof(request))) {
			ret = -EFAULT;
			break;
		}
		request.name[CAHOOK_NAME_MAX - 1] = '\0';
		address = cahook_lookup_kernel_symbol(request.name);
		if (!address) {
			ret = -ENOENT;
			break;
		}
		request.address = (u32)address;
		if (copy_to_user(user, &request, sizeof(request)))
			ret = -EFAULT;
		break;
	}
	case CAHOOK_IOC_MEM_READ: {
		struct cahook_mem request;

		if (copy_from_user(&request, user, sizeof(request))) {
			ret = -EFAULT;
			break;
		}
		if (!request.length || request.length > CAHOOK_DATA_MAX) {
			ret = -EINVAL;
			break;
		}
		ret = safe_read(request.data, request.address, request.length);
		if (!ret && copy_to_user(user, &request, sizeof(request)))
			ret = -EFAULT;
		break;
	}
	case CAHOOK_IOC_MEM_WRITE: {
		struct cahook_mem request;
		bool code;

		if (!ctx_can_write(ctx)) {
			ret = -EPERM;
			break;
		}
		if (copy_from_user(&request, user, sizeof(request))) {
			ret = -EFAULT;
			break;
		}
		if (!request.length || request.length > CAHOOK_DATA_MAX ||
		    !write_allowed(ctx, request.address, request.length,
				   CAHOOK_RANGE_WRITE)) {
			ret = -EPERM;
			break;
		}
		code = write_allowed(ctx, request.address, request.length,
				     CAHOOK_RANGE_WRITE | CAHOOK_RANGE_CODE);
		ret = safe_write(request.address, request.data,
				 request.length, code);
		break;
	}
	case CAHOOK_IOC_SYMBOL_READ:
	case CAHOOK_IOC_SYMBOL_WRITE: {
		struct cahook_symbol_mem request;
		unsigned long base;
		u32 address;
		bool code;

		if (copy_from_user(&request, user, sizeof(request))) {
			ret = -EFAULT;
			break;
		}
		request.name[CAHOOK_NAME_MAX - 1] = '\0';
		if (!request.length || request.length > CAHOOK_DATA_MAX) {
			ret = -EINVAL;
			break;
		}
		base = cahook_lookup_kernel_symbol(request.name);
		if (!base) {
			ret = -ENOENT;
			break;
		}
		address = (u32)base + request.offset;
		request.address = address;
		if (command == CAHOOK_IOC_SYMBOL_READ) {
			ret = safe_read(request.data, address, request.length);
		} else {
			if (!ctx_can_write(ctx) ||
			    !write_allowed(ctx, address, request.length,
					   CAHOOK_RANGE_WRITE)) {
				ret = -EPERM;
				break;
			}
			code = write_allowed(ctx, address, request.length,
					     CAHOOK_RANGE_WRITE |
					     CAHOOK_RANGE_CODE);
			ret = safe_write(address, request.data,
					 request.length, code);
		}
		if (!ret && copy_to_user(user, &request, sizeof(request)))
			ret = -EFAULT;
		break;
	}
	case CAHOOK_IOC_ALLOW_SYMBOL: {
		struct cahook_allow_symbol request;
		unsigned long base;

		if (!ctx_can_write(ctx)) {
			ret = -EPERM;
			break;
		}
		if (copy_from_user(&request, user, sizeof(request))) {
			ret = -EFAULT;
			break;
		}
		request.name[CAHOOK_NAME_MAX - 1] = '\0';
		base = cahook_lookup_kernel_symbol(request.name);
		if (!base) {
			ret = -ENOENT;
			break;
		}
		request.address = (u32)base + request.offset;
		ret = add_allowed_range(ctx, request.address, request.length,
					request.flags);
		if (!ret && copy_to_user(user, &request, sizeof(request)))
			ret = -EFAULT;
		break;
	}
	case CAHOOK_IOC_MMIO_READ: {
		struct cahook_mmio request;

		if (copy_from_user(&request, user, sizeof(request))) {
			ret = -EFAULT;
			break;
		}
		ret = mmio_read32(request.physical, &request.value);
		if (!ret && copy_to_user(user, &request, sizeof(request)))
			ret = -EFAULT;
		break;
	}
	case CAHOOK_IOC_MMIO_RMW: {
		struct cahook_mmio_rmw request;

		if (!ctx_can_write(ctx)) {
			ret = -EPERM;
			break;
		}
		if (copy_from_user(&request, user, sizeof(request))) {
			ret = -EFAULT;
			break;
		}
		ret = mmio_rmw32(request.physical, request.mask, request.value,
				 &request.old_value, &request.new_value);
		if (!ret && copy_to_user(user, &request, sizeof(request)))
			ret = -EFAULT;
		break;
	}
	case CAHOOK_IOC_PATCH_APPLY: {
		struct cahook_patch request;

		if (!ctx_can_write(ctx)) {
			ret = -EPERM;
			break;
		}
		if (copy_from_user(&request, user, sizeof(request))) {
			ret = -EFAULT;
			break;
		}
		request.name[CAHOOK_NAME_MAX - 1] = '\0';
		ret = patch_apply_locked(ctx, &request);
		if (!ret && copy_to_user(user, &request, sizeof(request)))
			ret = -EFAULT;
		break;
	}
	case CAHOOK_IOC_PATCH_RESTORE: {
		struct cahook_patch request;

		if (!ctx_can_write(ctx)) {
			ret = -EPERM;
			break;
		}
		if (copy_from_user(&request, user, sizeof(request))) {
			ret = -EFAULT;
			break;
		}
		ret = patch_restore_locked(request.id);
		break;
	}
	case CAHOOK_IOC_HOOK_INSTALL: {
		struct cahook_hook request;
		unsigned long target;
		unsigned long replacement;
		void *original;

		if (!ctx_can_write(ctx)) {
			ret = -EPERM;
			break;
		}
		if (copy_from_user(&request, user, sizeof(request))) {
			ret = -EFAULT;
			break;
		}
		request.target[CAHOOK_NAME_MAX - 1] = '\0';
		request.replacement[CAHOOK_NAME_MAX - 1] = '\0';
		target = request.target[0] ?
			cahook_lookup_kernel_symbol(request.target) :
			request.target_address;
		replacement = request.replacement[0] ?
			cahook_lookup_kernel_symbol(request.replacement) :
			request.replacement_address;
		if (!target || !replacement) {
			ret = -ENOENT;
			break;
		}
		ret = hook_install_locked((u32)target, (u32)replacement,
					  &original, &request.id);
		if (ret)
			break;
		request.target_address = (u32)target;
		request.replacement_address = (u32)replacement;
		request.original_address = (u32)(unsigned long)original;
		{
			int i;
			for (i = 0; i < CAHOOK_MAX_HOOKS; i++)
				if (hooks[i].active &&
				    hooks[i].id == request.id)
					memcpy(request.original_words,
					       hooks[i].original,
					       sizeof(request.original_words));
		}
		if (copy_to_user(user, &request, sizeof(request)))
			ret = -EFAULT;
		break;
	}
	case CAHOOK_IOC_HOOK_REMOVE: {
		struct cahook_hook request;

		if (!ctx_can_write(ctx)) {
			ret = -EPERM;
			break;
		}
		if (copy_from_user(&request, user, sizeof(request))) {
			ret = -EFAULT;
			break;
		}
		ret = hook_remove_locked(request.id);
		break;
	}
	case CAHOOK_IOC_ALLOW_ADDRESS: {
		struct cahook_allow_address request;

		if (!ctx_can_write(ctx)) {
			ret = -EPERM;
			break;
		}
		if (copy_from_user(&request, user, sizeof(request))) {
			ret = -EFAULT;
			break;
		}
		ret = add_allowed_range(ctx, request.address, request.length,
					request.flags);
		break;
	}
	case CAHOOK_IOC_ICACHE_FLUSH: {
		struct cahook_icache_flush request;

		if (!flush_icache_fn) {
			ret = -ENOSYS;
			break;
		}
		if (copy_from_user(&request, user, sizeof(request))) {
			ret = -EFAULT;
			break;
		}
		if (!request.length || request.length > 0x10000) {
			ret = -EINVAL;
			break;
		}
		/* Cache maintenance over the caller's own VA range; runs in the
		 * caller's mm context so the user range is mapped. Benign (no
		 * memory write), so no unlock token required. */
		flush_icache_fn(request.address,
				request.address + request.length);
		break;
	}
	default:
		ret = -ENOTTY;
		break;
	}
	mutex_unlock(&cahook_lock);
	return ret;
}

static const struct file_operations cahook_fops = {
	.owner = THIS_MODULE,
	.open = cahook_open,
	.release = cahook_release,
	.unlocked_ioctl = cahook_ioctl,
};

static struct miscdevice cahook_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "cahook",
	.fops = &cahook_fops,
	.mode = 0600,
};

/*
 * Config-driven plugin auto-loader.
 *
 * Plugins are separate KOs that link against this core's exported symbols, so
 * they cannot bind while the core is still MODULE_STATE_COMING (its init has
 * not returned). We therefore load them from a delayed work item that runs once
 * the core is LIVE. Each config line is handed to `modprobe <module> [params]`
 * via the usermode helper, so per-plugin parameters live inline in one file and
 * module dependencies resolve through the native modules.dep.
 */
#define CAHOOK_PLUGIN_CONF_MAX 8192
#define CAHOOK_PLUGIN_MAX_ARGS 24

static struct delayed_work cahook_plugin_work;

static void cahook_load_plugin_line(char *line)
{
	char *argv[CAHOOK_PLUGIN_MAX_ARGS + 2];
	static char *envp[] = {
		"HOME=/",
		"PATH=/sbin:/usr/sbin:/bin:/usr/bin",
		NULL
	};
	int argc = 0;
	int ret;
	char *tok;

	argv[argc++] = "/sbin/modprobe";
	while ((tok = strsep(&line, " \t")) != NULL) {
		if (*tok == '\0')
			continue;
		if (argc >= CAHOOK_PLUGIN_MAX_ARGS + 1)
			break;
		argv[argc++] = tok;
	}
	argv[argc] = NULL;
	if (argc < 2)
		return;

	ret = call_usermodehelper(argv[0], argv, envp, UMH_WAIT_PROC);
	cahook_info("cahook: load plugin '%s' via modprobe ret=%d\n",
		argv[1], ret);
}

static void cahook_plugin_loader(struct work_struct *work)
{
	struct file *filp;
	loff_t pos = 0;
	char *buf;
	char *cursor;
	char *line;
	ssize_t n;

	filp = filp_open(plugin_conf, O_RDONLY, 0);
	if (IS_ERR(filp)) {
		cahook_warn("cahook: plugin config '%s' unavailable (%ld); no plugins loaded\n",
			plugin_conf, PTR_ERR(filp));
		return;
	}

	buf = kmalloc(CAHOOK_PLUGIN_CONF_MAX + 1, GFP_KERNEL);
	if (!buf) {
		filp_close(filp, NULL);
		return;
	}

	n = kernel_read(filp, buf, CAHOOK_PLUGIN_CONF_MAX, &pos);
	filp_close(filp, NULL);
	if (n <= 0) {
		kfree(buf);
		return;
	}
	buf[n] = '\0';

	cursor = buf;
	while ((line = strsep(&cursor, "\n")) != NULL) {
		while (*line == ' ' || *line == '\t')
			line++;
		if (*line == '\0' || *line == '#')
			continue;
		cahook_load_plugin_line(line);
	}
	kfree(buf);
}

/*
 * The framework vtable: every primitive above, wired into one table. This is the
 * only interface plugins see -- the core exports just cahook_api_get()
 * (below), and every module reaches the primitives through the returned pointer.
 */
static const cahook_api_t cahook_api_instance = {
	.version = CAHOOK_API_VERSION,
	.size = sizeof(cahook_api_t),

	.log_level = &cahook_log_level,
	.log = cahook_log_emit,

	.lookup_symbol = cahook_lookup_kernel_symbol,
	.read = cahook_kernel_read,
	.write = cahook_kernel_write,
	.patch = cahook_kernel_patch,
	.search = cahook_kernel_search,

	.hook_install = cahook_hook_install_kernel,
	.hook_install_addr = cahook_hook_install_address_kernel,
	.hook_remove = cahook_hook_remove_kernel,

	.mmio_map = cahook_mmio_map,
	.mmio_unmap = cahook_mmio_unmap,
	.mmio_read32 = cahook_mmio_read32_kernel,
	.mmio_rmw32 = cahook_mmio_rmw32_kernel,
	.mmio_rmw_batch = cahook_mmio_rmw_batch_kernel,

	.scfg_register = cahook_scfg_register_keys,
	.scfg_unregister = cahook_scfg_unregister_keys,
	.scfg_read_u8 = cahook_scfg_read_u8,
	.scfg_read_u32 = cahook_scfg_read_u32,
	.scfg_enable_sdk_bridge = cahook_scfg_enable_sdk_bridge,

	.sdk_register = cahook_sdk_register_rules,
	.sdk_unregister = cahook_sdk_unregister_rules,
	.sdk_call_platform = cahook_sdk_call_platform,

	.module_watch_register = cahook_module_watch_register,
	.module_watch_unregister = cahook_module_watch_unregister,
};

const cahook_api_t *cahook_api_get(void)
{
	return &cahook_api_instance;
}
EXPORT_SYMBOL_GPL(cahook_api_get);

const cahook_api_t *cahook_api = &cahook_api_instance;

static int __init cahook_init(void)
{
	int ret;

	if (!resolver_addr || !valid_kernel_address((u32)resolver_addr, 4))
		return -EINVAL;
	lookup_name_fn = (kallsyms_lookup_name_fn_t)resolver_addr;
	probe_read_fn = (probe_kernel_read_fn_t)
		cahook_lookup_kernel_symbol("probe_kernel_read");
	probe_write_fn = (probe_kernel_write_fn_t)
		cahook_lookup_kernel_symbol("probe_kernel_write");
	sync_sched_fn = (synchronize_sched_fn_t)
		cahook_lookup_kernel_symbol("synchronize_sched");
	module_address_fn = (module_address_fn_t)
		cahook_lookup_kernel_symbol("__module_address");

	if (icache_flush_addr)
		flush_icache_fn = (icache_flush_fn_t)icache_flush_addr;
	else
		flush_icache_fn = (icache_flush_fn_t)
			cahook_lookup_kernel_symbol("rlx_flush_icache_range");

	if (!probe_read_fn || !module_address_fn)
		return -ENOSYS;
	if (write_enable && (!probe_write_fn || !flush_icache_fn))
		return -ENOSYS;
	if (!cahook_platform_valid(profile))
		return -EINVAL;

	ret = misc_register(&cahook_misc);
	if (ret)
		return ret;

	if (sdk_cb_addr) {
		mutex_lock(&cahook_lock);
		ret = scfg_sdk_bridge_ensure_locked(sdk_cb_addr);
		mutex_unlock(&cahook_lock);
		if (ret)
			cahook_warn("cahook: SCFG SDK bridge unavailable target=%08x ret=%d\n",
				sdk_cb_addr, ret);
	}

	cahook_info("cahook %s loaded: profile=%u(%s) write=%u hooks=%u resolver=%pK "
		"icache=%pK sdk=%08x\n", CAHOOK_VERSION, profile,
		cahook_platform_name(profile), write_enable, CAHOOK_MAX_HOOKS,
		lookup_name_fn,
		flush_icache_fn, sdk_cb_addr);

	/* Load configured plugins once we are LIVE (see cahook_plugin_loader). */
	INIT_DELAYED_WORK(&cahook_plugin_work, cahook_plugin_loader);
	schedule_delayed_work(&cahook_plugin_work, 0);
	return 0;
}

static void __exit cahook_exit(void)
{
	int i;

	cancel_delayed_work_sync(&cahook_plugin_work);

	mutex_lock(&cahook_lock);
	if (module_notifier_active) {
		unregister_module_notifier(&cahook_module_notifier);
		module_notifier_active = false;
	}
	memset(module_watch_records, 0, sizeof(module_watch_records));
	for (i = 0; i < CAHOOK_MAX_HOOKS; i++)
		if (hooks[i].active)
			(void)hook_remove_locked(hooks[i].id);
	for (i = 0; i < CAHOOK_MAX_PATCHES; i++)
		if (patches[i].active)
			(void)patch_restore_locked(patches[i].id);
	mutex_unlock(&cahook_lock);
	misc_deregister(&cahook_misc);
	cahook_dbg("cahook unloaded; active hooks and tracked patches restored\n");
}

module_init(cahook_init);
module_exit(cahook_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("missing233");
MODULE_DESCRIPTION("Runtime hook framework for Cortina RLX Kernel");
MODULE_VERSION(CAHOOK_VERSION);
