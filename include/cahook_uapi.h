#ifndef CAHOOK_UAPI_H
#define CAHOOK_UAPI_H

/* /dev/cahook ioctl ABI. Shared between kernel core and cahookctl. */

#include <linux/ioctl.h>
#include <linux/types.h>

#define CAHOOK_ABI_VERSION 3
#define CAHOOK_NAME_MAX 96
#define CAHOOK_DATA_MAX 256
#define CAHOOK_PATCH_MAX 32
#define CAHOOK_UNLOCK_TOKEN 0x4341484fU /* "CAHO" */

#define CAHOOK_RANGE_WRITE 0x00000001U
#define CAHOOK_RANGE_CODE  0x00000002U

struct cahook_info {
	__u32 abi_version;
	__u32 profile;
	__u32 write_enabled;
	__u32 resolver_ready;
	__u32 icache_ready;
	__u32 active_hooks;
	__u32 active_patches;
	__u32 reserved;
};

struct cahook_unlock {
	__u32 token;
	__u32 reserved;
};

struct cahook_lookup {
	char name[CAHOOK_NAME_MAX];
	__u32 address;
	__u32 reserved;
};

struct cahook_mem {
	__u32 address;
	__u32 length;
	__u8 data[CAHOOK_DATA_MAX];
};

struct cahook_symbol_mem {
	char name[CAHOOK_NAME_MAX];
	__u32 offset;
	__u32 length;
	__u32 address;
	__u8 data[CAHOOK_DATA_MAX];
};

struct cahook_allow_symbol {
	char name[CAHOOK_NAME_MAX];
	__u32 offset;
	__u32 length;
	__u32 flags;
	__u32 address;
};

struct cahook_allow_address {
	__u32 address;
	__u32 length;
	__u32 flags;
	__u32 reserved;
};

struct cahook_mmio {
	__u32 physical;
	__u32 value;
};

struct cahook_mmio_rmw {
	__u32 physical;
	__u32 mask;
	__u32 value;
	__u32 old_value;
	__u32 new_value;
};

struct cahook_patch {
	__u32 id;
	__u32 address;
	__u32 length;
	__u32 offset;
	char name[CAHOOK_NAME_MAX];
	__u8 expected[CAHOOK_PATCH_MAX];
	__u8 replacement[CAHOOK_PATCH_MAX];
	__u8 original[CAHOOK_PATCH_MAX];
};

struct cahook_hook {
	__u32 id;
	__u32 target_address;
	__u32 replacement_address;
	__u32 original_address;
	char target[CAHOOK_NAME_MAX];
	char replacement[CAHOOK_NAME_MAX];
	__u32 original_words[4];
};

/* Flush the I-cache for a caller-supplied virtual range. Needed because this
 * Lexra/Taroko kernel's userspace cacheflush() syscall faults; cahook_core
 * instead invokes the resolved rlx_flush_icache_range. Used by lib-cahook.so
 * after writing an inline-hook patch/trampoline into its own address space. */
struct cahook_icache_flush {
	__u32 address;
	__u32 length;
};

#define CAHOOK_IOC_MAGIC 'C'
#define CAHOOK_IOC_INFO \
	_IOR(CAHOOK_IOC_MAGIC, 0x00, struct cahook_info)
#define CAHOOK_IOC_UNLOCK \
	_IOW(CAHOOK_IOC_MAGIC, 0x01, struct cahook_unlock)
#define CAHOOK_IOC_LOOKUP \
	_IOWR(CAHOOK_IOC_MAGIC, 0x02, struct cahook_lookup)
#define CAHOOK_IOC_MEM_READ \
	_IOWR(CAHOOK_IOC_MAGIC, 0x03, struct cahook_mem)
#define CAHOOK_IOC_MEM_WRITE \
	_IOW(CAHOOK_IOC_MAGIC, 0x04, struct cahook_mem)
#define CAHOOK_IOC_SYMBOL_READ \
	_IOWR(CAHOOK_IOC_MAGIC, 0x05, struct cahook_symbol_mem)
#define CAHOOK_IOC_SYMBOL_WRITE \
	_IOWR(CAHOOK_IOC_MAGIC, 0x06, struct cahook_symbol_mem)
#define CAHOOK_IOC_ALLOW_SYMBOL \
	_IOWR(CAHOOK_IOC_MAGIC, 0x07, struct cahook_allow_symbol)
#define CAHOOK_IOC_MMIO_READ \
	_IOWR(CAHOOK_IOC_MAGIC, 0x08, struct cahook_mmio)
#define CAHOOK_IOC_MMIO_RMW \
	_IOWR(CAHOOK_IOC_MAGIC, 0x09, struct cahook_mmio_rmw)
#define CAHOOK_IOC_PATCH_APPLY \
	_IOWR(CAHOOK_IOC_MAGIC, 0x0a, struct cahook_patch)
#define CAHOOK_IOC_PATCH_RESTORE \
	_IOW(CAHOOK_IOC_MAGIC, 0x0b, struct cahook_patch)
#define CAHOOK_IOC_HOOK_INSTALL \
	_IOWR(CAHOOK_IOC_MAGIC, 0x0c, struct cahook_hook)
#define CAHOOK_IOC_HOOK_REMOVE \
	_IOW(CAHOOK_IOC_MAGIC, 0x0d, struct cahook_hook)
#define CAHOOK_IOC_ALLOW_ADDRESS \
	_IOW(CAHOOK_IOC_MAGIC, 0x0e, struct cahook_allow_address)
#define CAHOOK_IOC_ICACHE_FLUSH \
	_IOW(CAHOOK_IOC_MAGIC, 0x0f, struct cahook_icache_flush)

#endif
