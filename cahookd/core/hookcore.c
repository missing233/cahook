#include "cahook_hookcore.h"

#define MIPS_OP_LUI 0x0fU
#define MIPS_OP_ORI 0x0dU
#define MIPS_REG_T9 25U
#define MIPS_REG_K0 26U
#define MIPS_FUNCT_JR 0x08U

static int mips_relocation_safe(uint32_t instruction)
{
	uint32_t opcode = instruction >> 26;
	uint32_t rs;
	uint32_t funct;

	switch (opcode) {
	case 0x01: /* REGIMM (bltz/bgez/...) */
	case 0x02: /* j   */
	case 0x03: /* jal */
	case 0x04: /* beq */
	case 0x05: /* bne */
	case 0x06: /* blez */
	case 0x07: /* bgtz */
	case 0x14: /* beql */
	case 0x15: /* bnel */
	case 0x16: /* blezl */
	case 0x17: /* bgtzl */
		return 0;
	case 0x00: /* SPECIAL */
		funct = instruction & 0x3fU;
		return funct != 0x08U && funct != 0x09U; /* jr / jalr */
	case 0x10: /* COP0 */
	case 0x11: /* COP1 */
	case 0x12: /* COP2 */
	case 0x13: /* COP3 */
		rs = (instruction >> 21) & 0x1fU;
		return rs != 0x08U; /* bc1f/bc1t etc. */
	default:
		return 1;
	}
}

static uint32_t mips_lui(uint32_t reg, uint32_t value)
{
	return (MIPS_OP_LUI << 26) | (reg << 16) | ((value >> 16) & 0xffffU);
}

static uint32_t mips_ori(uint32_t dst, uint32_t src, uint32_t value)
{
	return (MIPS_OP_ORI << 26) | (src << 21) | (dst << 16) |
	       (value & 0xffffU);
}

static uint32_t mips_jr(uint32_t reg)
{
	return (reg << 21) | MIPS_FUNCT_JR;
}

int cahook_hc_relocatable(const uint32_t orig[CAHOOK_HC_HOOK_WORDS])
{
	int i;

	for (i = 0; i < CAHOOK_HC_HOOK_WORDS; i++)
		if (!mips_relocation_safe(orig[i]))
			return 0;
	return 1;
}

int cahook_hc_build(uint32_t target, uint32_t replacement,
		    const uint32_t orig[CAHOOK_HC_HOOK_WORDS],
		    uint32_t trampoline_addr,
		    uint32_t out_patch[CAHOOK_HC_HOOK_WORDS],
		    uint32_t out_tramp[CAHOOK_HC_TRAMP_WORDS])
{
	uint32_t return_addr = target + CAHOOK_HC_HOOK_WORDS * 4;
	int i;

	if (!cahook_hc_relocatable(orig))
		return -1;

	for (i = 0; i < CAHOOK_HC_TRAMP_WORDS; i++)
		out_tramp[i] = 0;

	/* Trampoline layout:
	 *   [0-1] restore $t9 = target (MIPS PIC call convention: prologue computes
	 *         $gp from $t9)
	 *   [2-5] relocated original prologue
	 *   [6-8] jump back to (target+16) via $t9 -- $t9 is dead after the PIC
	 *         prologue consumed it, and unlike $k0/$k1 it is a normal GPR the
	 *         kernel saves/restores across interrupts. (Earlier $k0 use was a
	 *         race: this Lexra kernel clobbers user $k0/$k1 on every exception,
	 *         proven by stress test -> jr $k0 occasionally jumped to garbage.)
	 *   [9]   delay slot */
	out_tramp[0] = mips_lui(MIPS_REG_T9, target);
	out_tramp[1] = mips_ori(MIPS_REG_T9, MIPS_REG_T9, target);
	out_tramp[2] = orig[0];
	out_tramp[3] = orig[1];
	out_tramp[4] = orig[2];
	out_tramp[5] = orig[3];
	out_tramp[6] = mips_lui(MIPS_REG_T9, return_addr);
	out_tramp[7] = mips_ori(MIPS_REG_T9, MIPS_REG_T9, return_addr);
	out_tramp[8] = mips_jr(MIPS_REG_T9);
	out_tramp[9] = 0; /* delay slot */
	(void)trampoline_addr;

	out_patch[0] = mips_lui(MIPS_REG_T9, replacement);
	out_patch[1] = mips_ori(MIPS_REG_T9, MIPS_REG_T9, replacement);
	out_patch[2] = mips_jr(MIPS_REG_T9);
	out_patch[3] = 0; /* branch delay slot */
	return 0;
}
