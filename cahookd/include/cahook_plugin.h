#ifndef CAHOOK_PLUGIN_H
#define CAHOOK_PLUGIN_H

#include <stddef.h>
#include <stdint.h>

#define CAHOOK_API_VERSION 1

struct cahook_hook {
	const char *object;      /* path substring; NULL/"" = main exe */
	const char *symbol;      /* dlsym name; ignored when NULL */
	uint32_t offset;         /* object-relative offset (used when symbol is NULL) */
	const uint8_t *expected;
	uint32_t expected_len;   /* prologue guard: skip if mismatch */
	void *replacement;
	void **original;         /* out: trampoline for calling the original */
};

struct cahook_plugin {
	const char *name;
	const char *target;      /* exec basename filter; NULL = any */
	const char *enable_env;  /* skip unless getenv(enable_env)=="1" */
	struct cahook_hook *hooks;
	unsigned int hook_count;
};


typedef struct cahook_api {
	uint32_t version;	/* == CAHOOK_API_VERSION */
	uint32_t size;		/* sizeof(struct cahook_api) for compat */

	void (*log)(const char *fmt, ...);

	/* Move n bytes into/out of a buffer the framework hands the plugin (e.g. an
	 * output buffer of a hooked function). The only sanctioned byte movers. */
	int (*mem_read)(void *dst, const void *src, size_t n);
	int (*mem_write)(void *dst, const void *src, size_t n);

	/* Lowest mapping base of the object whose path contains `needle`; NULL/""
	 * resolves the main executable. 0 if not mapped. */
	uintptr_t (*module_base)(const char *needle);
	/* module_base(object) + offset, or NULL if the object is not mapped. */
	void *(*resolve)(const char *object, uint32_t offset);
	/* Byte-pattern scan across [start, start+len); mask NULL = exact match.
	 * Returns the match address or NULL. */
	void *(*search)(const void *start, size_t len, const void *pattern,
			const void *mask, size_t pattern_len);
	/* Install a hook decided at runtime (same mechanics as the declarative
	 * array). Returns 0 on success. */
	int (*inline_hook)(const struct cahook_hook *hook);
} cahook_api_t;


extern const cahook_api_t *cahook_api;

#define CAHOOK_PLUGIN_API_DEFINE()  const cahook_api_t *cahook_api

static inline uint8_t  cahook_read_u8(uintptr_t a)  { return *(volatile uint8_t  *)a; }
static inline uint16_t cahook_read_u16(uintptr_t a) { return *(volatile uint16_t *)a; }
static inline uint32_t cahook_read_u32(uintptr_t a) { return *(volatile uint32_t *)a; }
static inline uint64_t cahook_read_u64(uintptr_t a) { return *(volatile uint64_t *)a; }


typedef const struct cahook_plugin *(*cahook_plugin_get_fn)(const cahook_api_t *api);

const struct cahook_plugin *cahook_plugin_get(const cahook_api_t *api);

#endif /* CAHOOK_PLUGIN_H */
