#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "cahookd.h"

/* MIPS O32 ptrace register indices (see arch/mips/include/asm/ptrace.h) */
#define MR_V0 2   /* return value */
#define MR_A0 4   /* arg0: dlopen path pointer */
#define MR_A1 5   /* arg1: dlopen flags */
#define MR_T9 25  /* PIC call target (MIPS ABI convention) */
#define MR_SP 29  /* stack pointer */
#define MR_RA 31  /* return address; set to 0 -> trap on return */
#define MR_PC 64  /* program counter */

#define O32_RTLD_NOW    0x0002
#define O32_RTLD_GLOBAL 0x0100
/* GLOBAL maps the injected runtime into the global symbol scope; a plugin .so
 * dlopened later is matched to this instance by soname instead of mapping a
 * second copy. */
#define O32_DLOPEN_FLAGS (O32_RTLD_NOW | O32_RTLD_GLOBAL)

static long peek_reg(pid_t pid, int idx)
{
	return ptrace(PTRACE_PEEKUSER, pid, (void *)(long)idx, 0);
}

static int poke_reg(pid_t pid, int idx, unsigned long val)
{
	return ptrace(PTRACE_POKEUSER, pid, (void *)(long)idx, (void *)val);
}

static int write_mem(pid_t pid, unsigned long addr, const void *src, size_t len)
{
	const unsigned char *p = src;
	size_t i;

	for (i = 0; i < len; i += sizeof(long)) {
		unsigned long word = 0;
		size_t chunk = len - i < sizeof(long) ? len - i : sizeof(long);

		/* preserve trailing bytes of the last partial word */
		if (chunk < sizeof(long)) {
			errno = 0;
			word = (unsigned long)ptrace(PTRACE_PEEKDATA, pid,
						     (void *)(addr + i), 0);
			if (errno)
				return -1;
		}
		memcpy(&word, p + i, chunk);
		if (ptrace(PTRACE_POKEDATA, pid, (void *)(addr + i),
			   (void *)word))
			return -1;
	}
	return 0;
}

static int wait_stop(pid_t pid, int *sig)
{
	int status;

	if (waitpid(pid, &status, 0) < 0)
		return -1;
	if (WIFEXITED(status) || WIFSIGNALED(status))
		return -1;
	if (sig)
		*sig = WIFSTOPPED(status) ? WSTOPSIG(status) : 0;
	return 0;
}

/* Resolve base + dynsym(symbol) of the first mapped object whose path contains
 * `libsubstr`, by reading that ELF file from the target's filesystem. */
static unsigned long resolve_remote(pid_t pid, const char *libsubstr,
				    const char *symbol)
{
	char maps[64];
	char line[1024];
	char libpath[768] = { 0 };
	unsigned long base = 0;
	FILE *fp;
	FILE *elf;
	Elf32_Ehdr eh;
	Elf32_Shdr sh;
	unsigned long dynsym_off = 0, dynsym_sz = 0, dynstr_off = 0;
	unsigned long result = 0;
	unsigned int i;

	snprintf(maps, sizeof(maps), "/proc/%d/maps", (int)pid);
	fp = fopen(maps, "r");
	if (!fp)
		return 0;
	while (fgets(line, sizeof(line), fp)) {
		unsigned long start, end, off;
		char perms[8], path[768];

		path[0] = '\0';
		if (sscanf(line, "%lx-%lx %7s %lx %*x:%*x %*u %767[^\n]",
			   &start, &end, perms, &off, path) < 5)
			continue;
		if (!strstr(path, libsubstr))
			continue;
		if (!base || start < base) {
			base = start;
			snprintf(libpath, sizeof(libpath), "%s", path);
		}
	}
	fclose(fp);
	if (!base || !libpath[0])
		return 0;

	elf = fopen(libpath, "rb");
	if (!elf)
		return 0;
	if (fread(&eh, sizeof(eh), 1, elf) != 1 ||
	    memcmp(eh.e_ident, ELFMAG, SELFMAG)) {
		fclose(elf);
		return 0;
	}
	for (i = 0; i < eh.e_shnum; i++) {
		if (fseek(elf, eh.e_shoff + (long)i * eh.e_shentsize, SEEK_SET))
			break;
		if (fread(&sh, sizeof(sh), 1, elf) != 1)
			break;
		if (sh.sh_type == SHT_DYNSYM) {
			dynsym_off = sh.sh_offset;
			dynsym_sz = sh.sh_size;
			/* sh_link is the .dynstr section index */
			Elf32_Shdr strsh;

			if (!fseek(elf, eh.e_shoff +
					     (long)sh.sh_link * eh.e_shentsize,
				   SEEK_SET) &&
			    fread(&strsh, sizeof(strsh), 1, elf) == 1)
				dynstr_off = strsh.sh_offset;
		}
	}
	if (dynsym_off && dynstr_off) {
		unsigned int n = dynsym_sz / sizeof(Elf32_Sym);

		for (i = 0; i < n && !result; i++) {
			Elf32_Sym sym;
			char name[128];

			if (fseek(elf, dynsym_off + (long)i * sizeof(sym),
				  SEEK_SET))
				break;
			if (fread(&sym, sizeof(sym), 1, elf) != 1)
				break;
			if (!sym.st_name || !sym.st_value)
				continue;
			if (fseek(elf, dynstr_off + sym.st_name, SEEK_SET))
				continue;
			if (!fgets(name, sizeof(name), elf))
				continue;
			if (!strcmp(name, symbol))
				result = base + sym.st_value;
		}
	}
	fclose(elf);
	return result;
}

/* Inject lib_path into a target that is ALREADY ptrace-stopped (attached by the
 * caller). Saves/restores regs; does not attach or detach. */
static int do_inject(pid_t pid, const char *lib_path, unsigned long *handle_out)
{
	unsigned long saved[32];
	unsigned long saved_pc;
	unsigned long dlopen_addr;
	unsigned long sp, scratch;
	size_t pathlen = strlen(lib_path) + 1;
	int sig = 0;
	int i;
	int rc = -1;

	dlopen_addr = resolve_remote(pid, "libc", "__libc_dlopen_mode");
	if (!dlopen_addr)
		dlopen_addr = resolve_remote(pid, "libdl", "dlopen");
	if (!dlopen_addr) {
		fprintf(stderr, "cahookd: pid %d: cannot resolve dlopen\n", pid);
		return -1;
	}

	for (i = 0; i < 32; i++)
		saved[i] = (unsigned long)peek_reg(pid, i);
	saved_pc = (unsigned long)peek_reg(pid, MR_PC);

	sp = (unsigned long)peek_reg(pid, MR_SP);
	scratch = (sp - 512) & ~0xfUL;
	if (write_mem(pid, scratch, lib_path, pathlen))
		goto restore;

	poke_reg(pid, MR_A0, scratch);
	poke_reg(pid, MR_A1, O32_DLOPEN_FLAGS);
	poke_reg(pid, MR_T9, dlopen_addr);
	poke_reg(pid, MR_RA, 0);
	poke_reg(pid, MR_SP, (scratch - 32) & ~0xfUL);
	poke_reg(pid, MR_PC, dlopen_addr);

	if (ptrace(PTRACE_CONT, pid, 0, 0))
		goto restore;
	if (wait_stop(pid, &sig))
		goto restore;
	if (handle_out)
		*handle_out = (unsigned long)peek_reg(pid, MR_V0);
	rc = 0;

restore:
	for (i = 0; i < 32; i++)
		poke_reg(pid, i, saved[i]);
	poke_reg(pid, MR_PC, saved_pc);
	return rc;
}

/* AT_ENTRY runtime address of the executable from /proc/pid/auxv (already
 * relocated by the kernel, so correct for PIE). 0 if not found. */
#define O32_AT_ENTRY 9
static unsigned long read_auxv_entry(pid_t pid)
{
	char path[64];
	unsigned long pair[2];
	FILE *fp;
	unsigned long entry = 0;

	snprintf(path, sizeof(path), "/proc/%d/auxv", (int)pid);
	fp = fopen(path, "rb");
	if (!fp)
		return 0;
	while (fread(pair, sizeof(pair), 1, fp) == 1) {
		if (pair[0] == 0)
			break;
		if (pair[0] == O32_AT_ENTRY) {
			entry = pair[1];
			break;
		}
	}
	fclose(fp);
	return entry;
}

#define MIPS_BREAK_INSN 0x0000000dU /* break 0 -> SIGTRAP */

/* Launch argv under ptrace and inject lib_path after ld.so has mapped libc but
 * before the executable's main runs, then detach. At the execve stop only the
 * executable + interpreter are mapped (no libc yet), so we run to a breakpoint
 * planted at the executable entry point (ld.so has finished and libc is mapped
 * there) and inject from that clean stop. */
pid_t cahookd_launch_inject(const char *lib_path, char *const argv[],
			    unsigned long *handle_out)
{
	pid_t pid = fork();
	int status;
	unsigned long entry, orig_insn;

	if (pid < 0)
		return -1;
	if (pid == 0) {
		ptrace(PTRACE_TRACEME, 0, 0, 0);
		execv(argv[0], argv);
		_exit(127);
	}
	/* Stop at the execve boundary (interpreter entry). */
	if (waitpid(pid, &status, 0) < 0)
		return -1;
	if (!WIFSTOPPED(status)) {
		fprintf(stderr, "cahookd: launch: child not stopped (0x%x)\n",
			status);
		return -1;
	}

	entry = read_auxv_entry(pid);
	if (!entry) {
		fprintf(stderr, "cahookd: launch: no AT_ENTRY\n");
		goto detach;
	}

	/* Plant a breakpoint at the executable entry; POKEDATA flushes the
	 * I-cache via the kernel page path (the cacheflush syscall is the broken
	 * one, not this). */
	errno = 0;
	orig_insn = (unsigned long)ptrace(PTRACE_PEEKDATA, pid, (void *)entry, 0);
	if (errno) {
		fprintf(stderr, "cahookd: launch: peek entry %#lx failed\n", entry);
		goto detach;
	}
	if (ptrace(PTRACE_POKEDATA, pid, (void *)entry, (void *)MIPS_BREAK_INSN))
		goto detach;

	if (ptrace(PTRACE_CONT, pid, 0, 0))
		goto detach;
	if (waitpid(pid, &status, 0) < 0 || !WIFSTOPPED(status)) {
		fprintf(stderr, "cahookd: launch: entry bp not hit (0x%x)\n",
			status);
		goto detach;
	}

	/* Restore the original instruction and rewind PC onto it. */
	ptrace(PTRACE_POKEDATA, pid, (void *)entry, (void *)orig_insn);
	poke_reg(pid, MR_PC, entry);

	/* libc is mapped now -> dlopen resolves. */
	if (do_inject(pid, lib_path, handle_out))
		fprintf(stderr, "cahookd: launch: inject FAILED\n");

detach:
	ptrace(PTRACE_DETACH, pid, 0, 0);
	return pid;
}
