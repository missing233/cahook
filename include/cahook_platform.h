#ifndef CAHOOK_PLATFORM_H
#define CAHOOK_PLATFORM_H

#include <linux/types.h>

#define CAHOOK_PLATFORM_NONE 0U
#define CAHOOK_PLATFORM_SATURN2_SFU 1U
#define CAHOOK_PLATFORM_SATURN_SFPPLUS 2U

#ifndef CAHOOK_DEFAULT_PLATFORM_PROFILE
#define CAHOOK_DEFAULT_PLATFORM_PROFILE CAHOOK_PLATFORM_NONE
#endif

static inline const char *cahook_platform_name(u32 profile)
{
	switch (profile) {
	case CAHOOK_PLATFORM_NONE:
		return "none";
	case CAHOOK_PLATFORM_SATURN2_SFU:
		return "saturn2_sfu";
	case CAHOOK_PLATFORM_SATURN_SFPPLUS:
		return "saturn_sfpplus";
	default:
		return "unknown";
	}
}

static inline bool cahook_platform_valid(u32 profile)
{
	return profile == CAHOOK_PLATFORM_NONE ||
	       profile == CAHOOK_PLATFORM_SATURN2_SFU ||
	       profile == CAHOOK_PLATFORM_SATURN_SFPPLUS;
}

#endif
