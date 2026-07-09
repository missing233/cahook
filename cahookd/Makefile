# cahookd: userspace supervisor (cahookd) + in-process runtime (lib-cahook.so)
#          + pluggable plugins (plugins/*.so).
#
# Mirrors the kernel/ layout: core/ holds the framework, plugins/ holds drop-in
# plugins. Unlike the kernel modules and the freestanding cahookctl, these link
# against libc (ptrace, dlopen, mmap, cacheflush). For binaries that must RUN on
# the target, build with the ABI-matched crosstool-NG toolchain (gcc9.5 +
# glibc2.30) and the target float/arch ABI, e.g.:
#
#   make CROSS_COMPILE=mipsel-ctng-linux-gnu- \
#        ABIFLAGS="-march=mips1 -mabi=32 -msoft-float"
#
# The default uses whatever CROSS_COMPILE points at with the toolchain's own ABI,
# which is fine for a compile/link sanity check but not for deployment.

CROSS_COMPILE ?= mipsel-linux-gnu-
CC := $(CROSS_COMPILE)gcc

ABIFLAGS ?=
CFLAGS ?= -O2 -Wall -Wextra
CFLAGS += $(ABIFLAGS) -Iinclude -I../include
LDFLAGS ?=

RT_CFLAGS := $(CFLAGS) -fPIC

DAEMON_SRCS := core/cahookd.c core/inject.c
RT_SRCS  := core/runtime.c core/hookcore.c

# Each plugins/<name>/ directory builds to plugins/cahook-<name>.so from all of
# its .c sources -- mirrors the kernel/plugins/<name>/ layout (one plugin dir,
# many sources, one output .so). Drop a new .c into the dir and it's picked up.
PLUGIN_DIRS := $(notdir $(patsubst %/,%,$(wildcard plugins/*/)))
PLUGIN_SOS  := $(patsubst %,plugins/cahook-%.so,$(PLUGIN_DIRS))

all: cahookd lib-cahook.so $(PLUGIN_SOS)

cahookd: $(DAEMON_SRCS)
	$(CC) $(CFLAGS) $(DAEMON_SRCS) $(LDFLAGS) -o $@

# SONAME so that the ptrace-injected instance (loaded by path) is matched and
# reused when a plugin's DT_NEEDED references it.
lib-cahook.so: $(RT_SRCS)
	$(CC) $(RT_CFLAGS) $(RT_SRCS) -shared -ldl -Wl,-soname,lib-cahook.so -o $@

# One rule per plugin directory: compile every plugins/<name>/*.c into
# plugins/cahook-<name>.so. Plugins link against lib-cahook.so so the framework
# symbols (cahook_log, cahook_mem_*) resolve via DT_NEEDED -- the injected
# lib-cahook isn't in the global scope yet when its constructor dlopens them.
define PLUGIN_rule
plugins/cahook-$(1).so: $$(wildcard plugins/$(1)/*.c) lib-cahook.so
	$$(CC) $$(RT_CFLAGS) $$(wildcard plugins/$(1)/*.c) -L. -l:lib-cahook.so -shared -o $$@
endef
$(foreach p,$(PLUGIN_DIRS),$(eval $(call PLUGIN_rule,$(p))))

clean:
	rm -f cahookd lib-cahook.so plugins/*.so

.PHONY: all clean
