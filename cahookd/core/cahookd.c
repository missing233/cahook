#define _GNU_SOURCE
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "cahookd.h"

static void usage(const char *argv0)
{
	fprintf(stderr,
		"usage: %s --lib /path/to/lib-cahook.so -- <program> [args...]\n"
		"  --lib PATH   runtime .so injected into the target (required)\n"
		"\n"
		"cahookd starts <program> under ptrace and injects the runtime at its\n"
		"entry point -- after ld.so has mapped libc, before main runs -- then\n"
		"detaches. The runtime loads the plugins listed in the plugin config\n"
		"(default /etc/cahook/plugins.conf; see conf/plugins.conf.example).\n",
		argv0);
}

int main(int argc, char **argv)
{
	const char *lib_path = NULL;
	unsigned long handle = 0;
	pid_t child;
	int c;

	static const struct option opts[] = {
		{ "lib", required_argument, 0, 'l' },
		{ "help", no_argument, 0, 'h' },
		{ 0, 0, 0, 0 },
	};

	while ((c = getopt_long(argc, argv, "+l:h", opts, NULL)) != -1) {
		switch (c) {
		case 'l':
			lib_path = optarg;
			break;
		default:
			usage(argv[0]);
			return c == 'h' ? 0 : 2;
		}
	}
	if (!lib_path || optind >= argc) {
		usage(argv[0]);
		return 2;
	}

	child = cahookd_launch_inject(lib_path, &argv[optind], &handle);
	if (child < 0) {
		fprintf(stderr, "cahookd: launch failed\n");
		return 1;
	}
	fprintf(stderr, "cahookd: launched pid=%d lib=%s handle=0x%lx\n",
		(int)child, lib_path, handle);
	return 0;
}
