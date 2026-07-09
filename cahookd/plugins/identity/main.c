/*
 * Template cahookd plugin.
 *
 * Example plugin: it declares one hook on a function
 * in the target process and logs the call before passing through. Copy this to
 * start a new plugin. Inert by default (hook_count=0) until you fill in a real
 * offset and flip hook_count to 1.
 */

#include <stdint.h>

#include "cahook_plugin.h"

CAHOOK_PLUGIN_API_DEFINE();

/* Filled by the framework with a trampoline that calls the original. */
static long (*orig_example)(long a0, long a1, long a2, long a3);

static long repl_example(long a0, long a1, long a2, long a3)
{
	long ret = orig_example(a0, a1, a2, a3);

	cahook_api->log("identity: example called, ret=%ld\n", ret);
	return ret;
}

static struct cahook_hook hooks[] = {
	{
		.object   = NULL,        /* main executable */
		.symbol   = NULL,
		.offset   = 0x0,         /* TODO: real getter offset */
		.expected = NULL,        /* optional prologue guard */
		.replacement = repl_example,
		.original = (void **)&orig_example,
	},
};

static const struct cahook_plugin plugin = {
	.name       = "identity",
	.target     = "ca-app",
	.enable_env = "CAHOOK_ENABLE_IDENTITY",
	.hooks      = hooks,
	.hook_count = 0,                 /* set to 1 once .offset is validated */
};

const struct cahook_plugin *cahook_plugin_get(const cahook_api_t *api)
{
	cahook_api = api;
	return &plugin;
}
