/*
 * MIPS O32 entry point and raw syscall wrapper.
 */
	.set	noreorder
	.set	mips1
	.text

	/* _start: load argc/argv from stack, call main(), exit(retval) */
	.globl	_start
	.ent	_start
_start:
	lw	$4, 0($29)	/* argc */
	addiu	$5, $29, 4	/* argv */
	jal	main
	nop
	move	$4, $2		/* exit code = main() return */
	li	$2, 4001	/* __NR_exit */
	syscall
	nop
	.end	_start

	/* long cahook_syscall3(long nr, long a0, long a1, long a2)
	 * Returns positive result or negative errno. */
	.globl	cahook_syscall3
	.ent	cahook_syscall3
cahook_syscall3:
	move	$2, $4		/* $v0 = syscall number */
	move	$4, $5		/* shift args down */
	move	$5, $6
	move	$6, $7
	move	$7, $0
	syscall
	beq	$7, $0, 1f	/* $a3 == 0 means success */
	nop
	subu	$2, $0, $2	/* negate errno on error */
1:
	jr	$31
	nop
	.end	cahook_syscall3
