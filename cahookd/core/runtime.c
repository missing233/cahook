#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <dlfcn.h>
#include <unistd.h>

#include "cahook_plugin.h"
#include "cahook_hookcore.h"

void cahook_log(const char *fmt, ...);
int cahook_mem_read(void *dst, const void *src, size_t n);
int cahook_mem_write(void *dst, const void *src, size_t n);

struct cahook_icache_flush {
	uint32_t address;
	uint32_t length;
};
#define CAHOOK_IOC_ICACHE_FLUSH _IOW('C', 0x0f, struct cahook_icache_flush)

static long g_page_size;

static int g_cahook_fd = -1;

static int hc_icache_flush(void *addr, size_t len)
{
	struct cahook_icache_flush req;

	if (g_cahook_fd < 0)
		g_cahook_fd = open("/dev/cahook", O_RDWR);
	if (g_cahook_fd < 0) {
		cahook_log("cahook: /dev/cahook open failed (errno=%d)\n", errno);
		return -1;
	}
	req.address = (uint32_t)(uintptr_t)addr;
	req.length = (uint32_t)len;
	if (ioctl(g_cahook_fd, CAHOOK_IOC_ICACHE_FLUSH, &req)) {
		cahook_log("cahook: ICACHE_FLUSH ioctl failed (errno=%d)\n", errno);
		return -1;
	}
	return 0;
}

void cahook_log(const char *fmt, ...)
{
	const char *path = getenv("CAHOOK_LOG");
	char line[512];
	va_list ap;
	int n;
	int fd;

	if (!path)
		path = "/tmp/cahook.log";
	va_start(ap, fmt);
	n = vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (n < 0)
		return;
	if (n > (int)sizeof(line))
		n = sizeof(line);
	fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0644);
	if (fd < 0)
		return;
	(void)!write(fd, line, n);
	close(fd);
}

int cahook_mem_write(void *dst, const void *src, size_t n)
{
	if (!dst || !src)
		return -1;
	memcpy(dst, src, n);
	return 0;
}

int cahook_mem_read(void *dst, const void *src, size_t n)
{
	if (!dst || !src)
		return -1;
	memcpy(dst, src, n);
	return 0;
}

static uintptr_t object_base(const char *needle)
{
	char exe[512] = { 0 };
	char line[1024];
	uintptr_t best = 0;
	FILE *fp;

	if (!needle || !needle[0]) {
		ssize_t len = readlink("/proc/self/exe", exe, sizeof(exe) - 1);

		if (len <= 0)
			return 0;
		exe[len] = '\0';
		needle = exe;
	}

	fp = fopen("/proc/self/maps", "r");
	if (!fp)
		return 0;
	while (fgets(line, sizeof(line), fp)) {
		unsigned long start;
		unsigned long end;
		char perms[8];
		unsigned long off;
		char path[768];

		path[0] = '\0';
		if (sscanf(line, "%lx-%lx %7s %lx %*x:%*x %*u %767[^\n]",
			   &start, &end, perms, &off, path) < 5)
			continue;
		if (!strstr(path, needle))
			continue;
		if (!best || start < best)
			best = start;
	}
	fclose(fp);
	return best;
}

static int make_writable(uintptr_t addr, size_t len, int prot)
{
	uintptr_t page = addr & ~((uintptr_t)g_page_size - 1);
	size_t span = (addr + len) - page;

	return mprotect((void *)page, span, prot);
}

static int install_hook(const char *plugin, struct cahook_hook *hook)
{
	uint32_t orig[CAHOOK_HC_HOOK_WORDS];
	uint32_t patch[CAHOOK_HC_HOOK_WORDS];
	uint32_t tramp[CAHOOK_HC_TRAMP_WORDS];
	uintptr_t target;
	uintptr_t base;
	void *tramp_page;

	(void)hook->symbol;
	base = object_base(hook->object);
	if (!base) {
		cahook_log("cahook: %s: object '%s' not mapped\n",
				 plugin, hook->object ? hook->object : "(exe)");
		return -1;
	}
	target = base + hook->offset;

	memcpy(orig, (const void *)target, sizeof(orig));

	if (hook->expected && hook->expected_len) {
		uint32_t cmp = hook->expected_len;

		if (cmp > sizeof(orig))
			cmp = sizeof(orig);
		if (memcmp(orig, hook->expected, cmp)) {
			cahook_log("cahook: %s: prologue guard mismatch at %p; skipping\n",
					 plugin, (void *)target);
			return -1;
		}
	}

	if (!cahook_hc_relocatable(orig)) {
		cahook_log("cahook: %s: non-relocatable prologue at %p; skipping\n",
				 plugin, (void *)target);
		return -1;
	}

	tramp_page = mmap(NULL, g_page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (tramp_page == MAP_FAILED) {
		cahook_log("cahook: %s: trampoline mmap failed\n", plugin);
		return -1;
	}

	if (cahook_hc_build((uint32_t)target, (uint32_t)(uintptr_t)hook->replacement,
			    orig, (uint32_t)(uintptr_t)tramp_page, patch, tramp)) {
		munmap(tramp_page, g_page_size);
		return -1;
	}

	memcpy(tramp_page, tramp, sizeof(tramp));
	hc_icache_flush(tramp_page, sizeof(tramp));

	if (make_writable(target, sizeof(patch),
			  PROT_READ | PROT_WRITE | PROT_EXEC)) {
		cahook_log("cahook: %s: mprotect target failed\n", plugin);
		munmap(tramp_page, g_page_size);
		return -1;
	}
	memcpy((void *)target, patch, sizeof(patch));
	hc_icache_flush((void *)target, sizeof(patch));
	make_writable(target, sizeof(patch), PROT_READ | PROT_EXEC);

	if (hook->original)
		*hook->original = tramp_page;

	cahook_log("cahook: %s: hooked %p -> %p (tramp %p)\n",
			 plugin, (void *)target, hook->replacement, tramp_page);
	return 0;
}

static void *cahook_rt_resolve(const char *object, uint32_t offset)
{
	uintptr_t base = object_base(object);

	return base ? (void *)(base + offset) : NULL;
}

static void *cahook_rt_search(const void *start, size_t len, const void *pattern,
			      const void *mask, size_t pattern_len)
{
	const uint8_t *base = start;
	const uint8_t *pat = pattern;
	const uint8_t *msk = mask;
	size_t i;

	if (!start || !pattern || !pattern_len || len < pattern_len)
		return NULL;
	for (i = 0; i + pattern_len <= len; i++) {
		size_t j;

		for (j = 0; j < pattern_len; j++) {
			uint8_t b = msk ? (base[i + j] & msk[j]) : base[i + j];
			uint8_t p = msk ? (pat[j] & msk[j]) : pat[j];

			if (b != p)
				break;
		}
		if (j == pattern_len)
			return (void *)(base + i);
	}
	return NULL;
}

static int cahook_rt_inline_hook(const struct cahook_hook *hook)
{
	if (!hook)
		return -1;
	return install_hook("(runtime)", (struct cahook_hook *)hook);
}

static const cahook_api_t g_api = {
	.version = CAHOOK_API_VERSION,
	.size = sizeof(cahook_api_t),
	.log = cahook_log,
	.mem_read = cahook_mem_read,
	.mem_write = cahook_mem_write,
	.module_base = object_base,
	.resolve = cahook_rt_resolve,
	.search = cahook_rt_search,
	.inline_hook = cahook_rt_inline_hook,
};

#define CAHOOK_MAX_EXT_PLUGINS 32
static const struct cahook_plugin *ext_plugins[CAHOOK_MAX_EXT_PLUGINS];
static unsigned int ext_count;

static void load_external_plugins(const char *conf_path)
{
	char line[512];
	FILE *fp = fopen(conf_path, "r");

	if (!fp) {
		cahook_log("cahook: plugin conf %s not found\n",
				 conf_path);
		return;
	}
	cahook_log("cahook: loading plugins from %s\n", conf_path);
	while (fgets(line, sizeof(line), fp)) {
		char *p = line;
		char *end;
		void *handle;
		cahook_plugin_get_fn getter;

		while (*p == ' ' || *p == '\t')
			p++;
		end = p + strlen(p);
		while (end > p && (end[-1] == '\n' || end[-1] == '\r' ||
				   end[-1] == ' ' || end[-1] == '\t'))
			end--;
		*end = '\0';
		if (!*p || *p == '#')
			continue;
		if (ext_count >= CAHOOK_MAX_EXT_PLUGINS) {
			cahook_log("cahook: plugin limit reached\n");
			break;
		}
		handle = dlopen(p, RTLD_NOW);
		if (!handle) {
			cahook_log("cahook: dlopen %s: %s\n",
					 p, dlerror());
			continue;
		}
		getter = (cahook_plugin_get_fn)dlsym(handle,
				"cahook_plugin_get");
		if (!getter) {
			cahook_log("cahook: %s: missing cahook_plugin_get\n", p);
			dlclose(handle);
			continue;
		}
		ext_plugins[ext_count] = getter(&g_api);
		if (ext_plugins[ext_count]) {
			cahook_log("cahook: loaded '%s' from %s\n",
					 ext_plugins[ext_count]->name, p);
			ext_count++;
		} else {
			dlclose(handle);
		}
	}
	fclose(fp);
}

static int plugin_enabled(const struct cahook_plugin *plugin)
{
	const char *value;

	if (!plugin->enable_env)
		return 1;
	value = getenv(plugin->enable_env);
	return value && value[0] == '1';
}

static int target_matches(const struct cahook_plugin *plugin)
{
	char exe[512];
	const char *base;
	ssize_t len;

	if (!plugin->target || !plugin->target[0])
		return 1;
	len = readlink("/proc/self/exe", exe, sizeof(exe) - 1);
	if (len <= 0)
		return 0;
	exe[len] = '\0';
	base = strrchr(exe, '/');
	base = base ? base + 1 : exe;
	return !strcmp(base, plugin->target);
}

/* Self-test */
__asm__(
	".set push\n"
	".set noreorder\n"
	".set nomacro\n"
	".globl hc_selftest_stub\n"
	".align 2\n"
	".ent hc_selftest_stub\n"
	"hc_selftest_stub:\n"
	"  addiu $sp,$sp,-8\n"
	"  nop\n"
	"  nop\n"
	"  nop\n"
	"  ori $v0,$zero,0x1111\n"
	"  addiu $sp,$sp,8\n"
	"  jr $ra\n"
	"  nop\n"
	".end hc_selftest_stub\n"
	".set pop\n");
extern int hc_selftest_stub(void);

static int (*g_selftest_orig)(void);

static int hc_selftest_repl(void)
{
	return g_selftest_orig() + 0x1111; /* 0x1111 + 0x1111 == 0x2222 */
}

static void cahook_selftest(void)
{
	uintptr_t target = (uintptr_t)&hc_selftest_stub;
	uint32_t orig[CAHOOK_HC_HOOK_WORDS];
	uint32_t patch[CAHOOK_HC_HOOK_WORDS];
	uint32_t tramp[CAHOOK_HC_TRAMP_WORDS];
	void *tramp_page;
	int result;

	memcpy(orig, (const void *)target, sizeof(orig));
	if (!cahook_hc_relocatable(orig)) {
		cahook_log("cahook: selftest stub not relocatable\n");
		return;
	}
	tramp_page = mmap(NULL, g_page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (tramp_page == MAP_FAILED) {
		cahook_log("cahook: selftest mmap failed\n");
		return;
	}
	if (cahook_hc_build((uint32_t)target, (uint32_t)(uintptr_t)hc_selftest_repl,
			    orig, (uint32_t)(uintptr_t)tramp_page, patch, tramp)) {
		munmap(tramp_page, g_page_size);
		return;
	}
	memcpy(tramp_page, tramp, sizeof(tramp));
	hc_icache_flush(tramp_page, sizeof(tramp));
	g_selftest_orig = (int (*)(void))tramp_page;

	if (make_writable(target, sizeof(patch),
			  PROT_READ | PROT_WRITE | PROT_EXEC)) {
		cahook_log("cahook: selftest mprotect failed\n");
		munmap(tramp_page, g_page_size);
		return;
	}
	memcpy((void *)target, patch, sizeof(patch));
	hc_icache_flush((void *)target, sizeof(patch));
	make_writable(target, sizeof(patch), PROT_READ | PROT_EXEC);

	result = hc_selftest_stub();
	cahook_log("cahook: selftest 0x%x %s\n",
			 result, result == 0x2222 ? "PASS" : "FAIL");
}

static void activate_plugin(const struct cahook_plugin *plugin)
{
	unsigned int h;

	if (!target_matches(plugin)) {
		cahook_log("cahook: %s: target mismatch, skip\n",
				 plugin->name);
		return;
	}
	if (!plugin_enabled(plugin)) {
		cahook_log("cahook: %s: disabled (set %s=1)\n",
				 plugin->name,
				 plugin->enable_env ? plugin->enable_env : "?");
		return;
	}
	cahook_log("cahook: %s: activating %u hook(s)\n",
			 plugin->name, plugin->hook_count);
	for (h = 0; h < plugin->hook_count; h++)
		install_hook(plugin->name, &plugin->hooks[h]);
	if (plugin->hook_count == 0)
		cahook_log("cahook: %s: no hooks defined\n",
				 plugin->name);
}

#define CAHOOK_DEFAULT_PLUGIN_CONF "/etc/cahook/plugins.conf"

__attribute__((constructor)) static void cahook_runtime_main(void)
{
	const char *conf;
	unsigned int i;

	g_page_size = sysconf(_SC_PAGESIZE);
	if (g_page_size <= 0)
		g_page_size = 4096;

	cahook_log("cahook: loaded into pid=%d\n", (int)getpid());

	conf = getenv("CAHOOK_PLUGIN_CONF");
	if (!conf)
		conf = CAHOOK_DEFAULT_PLUGIN_CONF;
	load_external_plugins(conf);

	for (i = 0; i < ext_count; i++)
		activate_plugin(ext_plugins[i]);

	if (getenv("CAHOOK_SELFTEST"))
		cahook_selftest();
}
