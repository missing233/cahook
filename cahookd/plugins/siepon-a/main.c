// SPDX-License-Identifier: GPL-2.0
/*
 * SIEPON-A identity override plugin for cahookd.
 *
 * Hooks OAM identity TLV getters in ca-app (via libca-oam.so.1) to report the
 * configured identity values to the OLT, instead of patching code immediates in
 * libca-oam.
 *
 *
 */

#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cahook_plugin.h"

CAHOOK_PLUGIN_API_DEFINE();

/*
 * OAM identity TLV slots. Each getter fills an output buffer the OLT reads
 * during discovery/OAM exchange. We let the original run, then overwrite the
 * buffer with the configured value via the framework memory API.
 *
 * Getter prototype in libca-oam:
 *   int oam_ident_get_XXX(void *ctx, char *out_buf, int buf_len)
 * Returns 0 on success; out_buf receives the TLV payload.
 */

#define SIEPON_A_MAX_VALUE_LEN 64

enum {
	SLOT_FW_VER = 0,
	SLOT_HW_VER,
	SLOT_CHIP_ID,
	SLOT_MFG_DATE,
	SLOT_VENDOR_ID,
	SLOT_MODEL,
	SLOT_COUNT
};

static const char *slot_names[SLOT_COUNT] = {
	"fw_ver", "hw_ver", "chip_id", "mfg_date", "vendor_id", "model"
};

struct siepon_a_slot {
	uint32_t offset;		/* object-relative offset of the getter */
	char value[SIEPON_A_MAX_VALUE_LEN];
	uint32_t value_len;
	uint8_t prologue[16];		/* expected prologue bytes (optional guard) */
	uint32_t prologue_len;
	int active;
};

static struct siepon_a_slot slots[SLOT_COUNT];
static struct cahook_hook hooks[SLOT_COUNT];
static unsigned int hook_count;

static int (*orig_fn[SLOT_COUNT])(void *, char *, int);

#define DEFINE_REPLACEMENT(idx)						\
static int repl_##idx(void *ctx, char *buf, int len)			\
{									\
	int ret = orig_fn[idx](ctx, buf, len);				\
	if (ret == 0 && buf && len > 0) {				\
		uint32_t want = slots[idx].value_len + 1; /* incl NUL */\
		if (want > (uint32_t)len)				\
			want = (uint32_t)len;				\
		cahook_api->mem_write(buf, slots[idx].value, want);	\
		cahook_api->log("siepon-a: %s overridden\n",		\
				 slot_names[idx]);			\
	}								\
	return ret;							\
}

DEFINE_REPLACEMENT(0)
DEFINE_REPLACEMENT(1)
DEFINE_REPLACEMENT(2)
DEFINE_REPLACEMENT(3)
DEFINE_REPLACEMENT(4)
DEFINE_REPLACEMENT(5)

static void *repl_table[SLOT_COUNT] = {
	repl_0, repl_1, repl_2, repl_3, repl_4, repl_5
};

static uint32_t parse_hex(const char *hex, uint8_t *out, uint32_t max_len)
{
	uint32_t i = 0;

	while (hex[0] && hex[1] && i < max_len) {
		unsigned int byte;
		char tmp[3] = { hex[0], hex[1], '\0' };

		if (sscanf(tmp, "%x", &byte) != 1)
			return 0;
		out[i++] = (uint8_t)byte;
		hex += 2;
	}
	return i;
}

/*
 * Configuration (all via environment variables):
 *
 *   CAHOOK_SIEPON_A_OFFSETS    "slot:offset,..."  getter offsets (required)
 *       e.g. "fw_ver:0x1a2b4,hw_ver:0x1a300,chip_id:0x1a350"
 *   CAHOOK_SIEPON_A_VALUES     "slot:value,..."   override payloads
 *       e.g. "fw_ver:V1.0.2.9,hw_ver:CA8271S-SFP,chip_id:CA8271S"
 *   CAHOOK_SIEPON_A_PROLOGUES  "slot:hexbytes,..."  optional prologue guards
 *       e.g. "fw_ver:27bdffd0,hw_ver:27bdffd0"
 *   CAHOOK_SIEPON_A_OBJECT     library path substring (default "libca-oam")
 *
 * Slots: fw_ver, hw_ver, chip_id, mfg_date, vendor_id, model.
 */
static int parse_kv_pairs(const char *env_name,
			   void (*handler)(int slot, const char *val))
{
	const char *env = getenv(env_name);
	char buf[1024];
	char *cursor, *pair;
	int count = 0;

	if (!env)
		return 0;
	strncpy(buf, env, sizeof(buf) - 1);
	buf[sizeof(buf) - 1] = '\0';
	cursor = buf;

	while ((pair = strsep(&cursor, ",")) != NULL) {
		char *colon = strchr(pair, ':');
		int i;

		if (!colon)
			continue;
		*colon = '\0';
		for (i = 0; i < SLOT_COUNT; i++) {
			if (!strcmp(pair, slot_names[i])) {
				handler(i, colon + 1);
				count++;
				break;
			}
		}
	}
	return count;
}

static void set_offset(int slot, const char *val)
{
	slots[slot].offset = (uint32_t)strtoul(val, NULL, 0);
	slots[slot].active = 1;
}

static void set_value(int slot, const char *val)
{
	uint32_t len = strlen(val);

	if (len >= SIEPON_A_MAX_VALUE_LEN)
		len = SIEPON_A_MAX_VALUE_LEN - 1;
	memcpy(slots[slot].value, val, len);   /* plugin-local config buffer */
	slots[slot].value[len] = '\0';
	slots[slot].value_len = len;
}

static void set_prologue(int slot, const char *val)
{
	slots[slot].prologue_len = parse_hex(val, slots[slot].prologue,
					     sizeof(slots[slot].prologue));
}

static void build_hooks(void)
{
	const char *obj = getenv("CAHOOK_SIEPON_A_OBJECT");
	int i;

	if (!obj)
		obj = "libca-oam";

	parse_kv_pairs("CAHOOK_SIEPON_A_OFFSETS", set_offset);
	parse_kv_pairs("CAHOOK_SIEPON_A_VALUES", set_value);
	parse_kv_pairs("CAHOOK_SIEPON_A_PROLOGUES", set_prologue);

	hook_count = 0;
	for (i = 0; i < SLOT_COUNT; i++) {
		if (!slots[i].active || !slots[i].value_len)
			continue;
		hooks[hook_count].object = obj;
		hooks[hook_count].symbol = NULL;
		hooks[hook_count].offset = slots[i].offset;
		hooks[hook_count].expected = slots[i].prologue_len ?
			slots[i].prologue : NULL;
		hooks[hook_count].expected_len = slots[i].prologue_len;
		hooks[hook_count].replacement = repl_table[i];
		hooks[hook_count].original = (void **)&orig_fn[i];
		hook_count++;
	}
}

static struct cahook_plugin plugin;

const struct cahook_plugin *cahook_plugin_get(const cahook_api_t *api)
{
	cahook_api = api;
	build_hooks();

	plugin.name = "siepon-a";
	plugin.target = "ca-app";
	plugin.enable_env = "CAHOOK_ENABLE_SIEPON_A";
	plugin.hooks = hooks;
	plugin.hook_count = hook_count;

	cahook_api->log("siepon-a: configured %u hook(s)\n", hook_count);
	return &plugin;
}
