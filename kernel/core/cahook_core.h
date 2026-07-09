#ifndef CAHOOK_CORE_H
#define CAHOOK_CORE_H

#include <linux/module.h>
#include <linux/types.h>
#include <linux/io.h>

#define CAHOOK_API_VERSION 1

#define CAHOOK_MMIO_BATCH_MAX 16
#define CAHOOK_SDK_RULE_NAME_MAX 64
#define CAHOOK_MODULE_EVENT_COMING 0x00000001U
#define CAHOOK_MODULE_EVENT_LIVE   0x00000002U
#define CAHOOK_MODULE_EVENT_GOING  0x00000004U

enum cahook_scfg_value_type {
	CAHOOK_SCFG_VALUE_U8,  /* 1-byte or zero-extended u32 depending on buffer length */
	CAHOOK_SCFG_VALUE_U8_COMPAT = CAHOOK_SCFG_VALUE_U8,
	CAHOOK_SCFG_VALUE_U32,
};

struct cahook_scfg_key {
	const char *name;
	enum cahook_scfg_value_type type;
	u32 value;
};

struct cahook_mmio_rmw_op {
	u32 physical;
	u32 mask;
	u32 value;
	u32 old_value;
	u32 new_value;
};

/* Passed to SDK handler callbacks during slot dispatch */
struct cahook_sdk_dispatch {
	u16 client_slot;
	u16 platform_slot;
	u16 payload_len;
	const char *name;
};

typedef int (*cahook_sdk_handler_fn)(
	const struct cahook_sdk_dispatch *dispatch, u8 *packet,
	u16 payload_len, void *context);

/* Read-only snapshot of a module passed to watch callbacks */
struct cahook_module_view {
	const char *name;
	unsigned long state;
	u32 event;
	unsigned long core_base;
	u32 core_size;
	u32 core_text_size;
	unsigned long init_base;
	u32 init_size;
	u32 init_text_size;
};

typedef int (*cahook_module_watch_fn)(const struct cahook_module_view *view,
				      void *context);

struct cahook_sdk_rule {
	u16 client_slot;
	u16 platform_slot;
	u16 payload_len;
	const char *name;
	cahook_sdk_handler_fn handler;
	void *context;
};

/*
 * Mapped MMIO register window. A plugin asks the framework to map its window
 * once via api->mmio_map(); the returned handle is then used with the inline
 * cahook_mmio_r32()/w32() accessors below, which compile to a single
 * __raw_readl/__raw_writel -- zero indirection on the hot path while keeping
 * the ioremap/iounmap inside the framework.
 */
struct cahook_mmio_win {
	void __iomem *va;
	u32 physical;
	u32 size;
};

/* Leveled logging (see the cahook_err/warn/info/dbg macros at the end). */
#define CAHOOK_LOG_ERR  0
#define CAHOOK_LOG_WARN 1
#define CAHOOK_LOG_INFO 2
#define CAHOOK_LOG_DBG  3

/*
 * The framework vtable. Fetched once via cahook_api_get(); never construct or
 * copy it. Control/setup calls (hooks, maps, registrations, lookups) go through
 * these pointers -- they run at init time, so the indirection is free. Per-access
 * hot paths use the inline accessors, not pointers.
 */
typedef struct cahook_api {
	u32 version;	/* == CAHOOK_API_VERSION */
	u32 size;	/* sizeof(struct cahook_api) for forward/backward compat */

	/* --- logging --- */
	int *log_level;	/* points at the core's runtime-writable gate */
	__printf(2, 3) void (*log)(int level, const char *fmt, ...);

	/* --- symbol resolution + guarded kernel memory --- */
	unsigned long (*lookup_symbol)(const char *name);
	int (*read)(void *dst, unsigned long address, u32 length);
	/* Guarded data write (probe_kernel_write, no icache flush); needs write_enable. */
	int (*write)(unsigned long address, const void *src, u32 length);
	/* Guarded code write (probe_kernel_write + icache flush); needs write_enable. */
	int (*patch)(unsigned long address, const void *src, u32 length);
	/* Bounded pattern scan over kernel memory (probe_kernel_read backed) so a
	 * plugin never hand-rolls a search. mask NULL = exact match. Returns the
	 * matched address, or 0 if not found. */
	unsigned long (*search)(unsigned long start, u32 length,
				const void *pattern, const void *mask,
				u32 pattern_len);

	/* --- inline hooks --- */
	int (*hook_install)(const char *target_name, void *replacement,
			    void **original, u32 *hook_id);
	int (*hook_install_addr)(unsigned long target, void *replacement,
				 void **original, u32 *hook_id);
	int (*hook_remove)(u32 hook_id);

	/* --- MMIO (no profile whitelist: the framework executes what is asked) --- */
	int (*mmio_map)(u32 physical, u32 size, struct cahook_mmio_win *out);
	void (*mmio_unmap)(struct cahook_mmio_win *win);
	int (*mmio_read32)(u32 physical, u32 *value);
	int (*mmio_rmw32)(u32 physical, u32 mask, u32 value,
			  u32 *old_value, u32 *new_value);
	int (*mmio_rmw_batch)(struct cahook_mmio_rmw_op *operations, u32 count);

	/* --- virtual SCFG keys (intercepts vendor ca_scfg_read) --- */
	int (*scfg_register)(const char *owner,
			     const struct cahook_scfg_key *keys, u32 count,
			     u32 log_limit, u32 *registration_id);
	int (*scfg_unregister)(u32 registration_id);
	int (*scfg_read_u8)(const char *key, u8 *value);
	int (*scfg_read_u32)(const char *key, u32 *value);
	int (*scfg_enable_sdk_bridge)(unsigned long sdk_cb_addr);

	/* --- SDK callback slot routing (intercepts ca_sdk_kern_api_cb) --- */
	int (*sdk_register)(const char *owner, unsigned long sdk_cb_addr,
			    const struct cahook_sdk_rule *rules, u32 count,
			    u32 log_limit, u32 *registration_id);
	int (*sdk_unregister)(u32 registration_id);
	int (*sdk_call_platform)(u16 platform_slot, u16 platform_payload_len,
				 u8 *packet);

	/* --- module lifecycle watchers --- */
	int (*module_watch_register)(const char *owner,
				     struct module *owner_module,
				     const char *module_name, u32 event_mask,
				     cahook_module_watch_fn callback,
				     void *context, u32 log_limit,
				     u32 *registration_id);
	int (*module_watch_unregister)(u32 registration_id);
} cahook_api_t;

/* The one and only exported core symbol. Returns the singleton vtable. */
const cahook_api_t *cahook_api_get(void);

/*
 * Each cahook module keeps its own pointer to the vtable. The core defines it
 * pointing at its own instance; a plugin defines it via CAHOOK_PLUGIN_API_DEFINE()
 * and binds it in its init with CAHOOK_BIND_API().
 */
extern const cahook_api_t *cahook_api;

#define CAHOOK_PLUGIN_API_DEFINE()  const cahook_api_t *cahook_api

#define CAHOOK_BIND_API()						\
	do {								\
		cahook_api = cahook_api_get();				\
		if (!cahook_api ||					\
		    cahook_api->version != CAHOOK_API_VERSION) {	\
			pr_err("cahook: API version mismatch (core=%s)\n", \
			       cahook_api ? "old" : "absent");		\
			return -EINVAL;					\
		}							\
	} while (0)

/*
 * Zero-overhead register accessors for a window mapped by api->mmio_map().
 * These inline to a single __raw_readl/__raw_writel: a plugin writes no raw
 * ioremap or pointer cast, yet pays no indirection versus the old private code.
 */
static inline u32 cahook_mmio_r32(const struct cahook_mmio_win *win, u32 offset)
{
	return __raw_readl(win->va + offset);
}

static inline void cahook_mmio_w32(const struct cahook_mmio_win *win, u32 offset,
				   u32 value)
{
	__raw_writel(value, win->va + offset);
}

/*
 * Leveled logging for plugins. Output is gated by the core's runtime-writable
 * cahook_log_level (0=err 1=warn 2=info 3=debug; default 2, writable via
 * /sys/module/cahook_core/parameters/cahook_log_level). The gate lives in the
 * macro, so suppressed calls cost only a compare -- no varargs eval. Routed
 * through the vtable's log/log_level so plugins hold no direct core symbol.
 */
#define cahook_log(level, fmt, ...)					\
	do {								\
		const cahook_api_t *__api = cahook_api;			\
		if (__api && (level) <= *__api->log_level)		\
			__api->log((level), fmt, ##__VA_ARGS__);	\
	} while (0)

#define cahook_err(fmt, ...)  cahook_log(CAHOOK_LOG_ERR,  fmt, ##__VA_ARGS__)
#define cahook_warn(fmt, ...) cahook_log(CAHOOK_LOG_WARN, fmt, ##__VA_ARGS__)
#define cahook_info(fmt, ...) cahook_log(CAHOOK_LOG_INFO, fmt, ##__VA_ARGS__)
#define cahook_dbg(fmt, ...)  cahook_log(CAHOOK_LOG_DBG,  fmt, ##__VA_ARGS__)

#endif
