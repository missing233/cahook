#ifndef CAHOOK_HOOKCORE_H
#define CAHOOK_HOOKCORE_H

#include <stdint.h>

#define CAHOOK_HC_HOOK_WORDS 4
#define CAHOOK_HC_TRAMP_WORDS 16

/* Returns 1 if the four-word prologue can be relocated into a trampoline. */
int cahook_hc_relocatable(const uint32_t orig[CAHOOK_HC_HOOK_WORDS]);

/* Build patch + trampoline arrays. Returns 0 on success, -1 if not relocatable. */
int cahook_hc_build(uint32_t target, uint32_t replacement,
		    const uint32_t orig[CAHOOK_HC_HOOK_WORDS],
		    uint32_t trampoline_addr,
		    uint32_t out_patch[CAHOOK_HC_HOOK_WORDS],
		    uint32_t out_tramp[CAHOOK_HC_TRAMP_WORDS]);

#endif /* CAHOOK_HOOKCORE_H */
