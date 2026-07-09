/*
 * cahookctl - MIPS CLI for /dev/cahook.
 * uses raw syscalls via start.S.
 */

#include "../include/cahook_uapi.h"

#define NULL ((void *)0)
#define O_RDWR 2

#define NR_WRITE 4004
#define NR_OPEN 4005
#define NR_CLOSE 4006
#define NR_IOCTL 4054

extern long cahook_syscall3(long number, long arg0, long arg1, long arg2);

static unsigned long string_length(const char *text)
{
	unsigned long length = 0;

	while (text[length])
		length++;
	return length;
}

static int string_equal(const char *left, const char *right)
{
	while (*left && *left == *right) {
		left++;
		right++;
	}
	return *left == *right;
}

static void memory_zero(void *destination, unsigned long length)
{
	unsigned char *bytes = destination;

	while (length--)
		*bytes++ = 0;
}

static void write_all(int fd, const char *data, unsigned long length)
{
	while (length) {
		long result = cahook_syscall3(NR_WRITE, fd, (long)data, length);

		if (result <= 0)
			return;
		data += result;
		length -= result;
	}
}

static void print_string(const char *text)
{
	write_all(1, text, string_length(text));
}

static void print_error_number(const char *operation, long result)
{
	char digits[12];
	unsigned int value;
	int position = 0;

	print_string(operation);
	print_string(" failed errno=");
	value = result < 0 ? (unsigned int)-result : (unsigned int)result;
	do {
		digits[position++] = '0' + value % 10;
		value /= 10;
	} while (value && position < (int)sizeof(digits));
	while (position--)
		write_all(2, &digits[position], 1);
	write_all(2, "\n", 1);
}

static void print_hex32(__u32 value)
{
	static const char digits[] = "0123456789abcdef";
	char output[10];
	int i;

	output[0] = '0';
	output[1] = 'x';
	for (i = 0; i < 8; i++)
		output[2 + i] = digits[(value >> ((7 - i) * 4)) & 0xf];
	write_all(1, output, sizeof(output));
}

static void print_decimal(__u32 value)
{
	char digits[12];
	int position = 0;

	do {
		digits[position++] = '0' + value % 10;
		value /= 10;
	} while (value && position < (int)sizeof(digits));
	while (position--)
		write_all(1, &digits[position], 1);
}

static void print_bytes(const __u8 *data, __u32 length)
{
	static const char digits[] = "0123456789abcdef";
	char output[2];
	__u32 i;

	for (i = 0; i < length; i++) {
		output[0] = digits[data[i] >> 4];
		output[1] = digits[data[i] & 0xf];
		write_all(1, output, 2);
	}
}

static int digit_value(char value)
{
	if (value >= '0' && value <= '9')
		return value - '0';
	if (value >= 'a' && value <= 'f')
		return value - 'a' + 10;
	if (value >= 'A' && value <= 'F')
		return value - 'A' + 10;
	return -1;
}

static int parse_u32(const char *text, __u32 *result)
{
	__u32 value = 0;
	int base = 10;
	int digit;

	if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
		base = 16;
		text += 2;
	}
	if (!*text)
		return -1;
	while (*text) {
		digit = digit_value(*text++);
		if (digit < 0 || digit >= base)
			return -1;
		value = value * base + digit;
	}
	*result = value;
	return 0;
}

static int parse_hex(const char *text, __u8 *output, __u32 capacity,
		     __u32 *length_out)
{
	unsigned long length = string_length(text);
	unsigned long i;

	if (!length || (length & 1) || length / 2 > capacity)
		return -1;
	for (i = 0; i < length / 2; i++) {
		int high = digit_value(text[i * 2]);
		int low = digit_value(text[i * 2 + 1]);

		if (high < 0 || low < 0)
			return -1;
		output[i] = (__u8)((high << 4) | low);
	}
	*length_out = length / 2;
	return 0;
}

static int copy_name(char destination[CAHOOK_NAME_MAX], const char *source)
{
	unsigned long length = string_length(source);
	unsigned long i;

	if (length >= CAHOOK_NAME_MAX)
		return -1;
	for (i = 0; i <= length; i++)
		destination[i] = source[i];
	return 0;
}

static long do_ioctl(int fd, unsigned long command, void *request)
{
	return cahook_syscall3(NR_IOCTL, fd, command, (long)request);
}

static int unlock_writes(int fd)
{
	struct cahook_unlock request;
	long result;

	memory_zero(&request, sizeof(request));
	request.token = CAHOOK_UNLOCK_TOKEN;
	result = do_ioctl(fd, CAHOOK_IOC_UNLOCK, &request);
	if (result < 0) {
		print_error_number("unlock", result);
		return -1;
	}
	return 0;
}

static int allow_symbol(int fd, const char *name, __u32 offset,
			__u32 length, __u32 flags)
{
	struct cahook_allow_symbol request;
	long result;

	memory_zero(&request, sizeof(request));
	if (copy_name(request.name, name))
		return -1;
	request.offset = offset;
	request.length = length;
	request.flags = flags;
	result = do_ioctl(fd, CAHOOK_IOC_ALLOW_SYMBOL, &request);
	if (result < 0) {
		print_error_number("allow-symbol", result);
		return -1;
	}
	print_string("allowed address=");
	print_hex32(request.address);
	print_string("\n");
	return 0;
}

static int allow_address(int fd, __u32 address, __u32 length, __u32 flags)
{
	struct cahook_allow_address request;
	long result;

	memory_zero(&request, sizeof(request));
	request.address = address;
	request.length = length;
	request.flags = flags;
	result = do_ioctl(fd, CAHOOK_IOC_ALLOW_ADDRESS, &request);
	if (result < 0) {
		print_error_number("allow-address", result);
		return -1;
	}
	return 0;
}

static void usage(void)
{
	print_string(
		"cahookctl info\n"
		"cahookctl lookup SYMBOL\n"
		"cahookctl read ADDRESS LENGTH\n"
		"cahookctl write ADDRESS HEXBYTES\n"
		"cahookctl sym-read SYMBOL OFFSET LENGTH\n"
		"cahookctl sym-write SYMBOL OFFSET HEXBYTES\n"
		"cahookctl mmio-read PHYSICAL\n"
		"cahookctl mmio-rmw PHYSICAL MASK VALUE\n"
		"cahookctl patch SYMBOL OFFSET EXPECTED_HEX REPLACEMENT_HEX\n"
		"cahookctl patch-at ADDRESS EXPECTED_HEX REPLACEMENT_HEX\n"
		"cahookctl restore PATCH_ID\n"
		"cahookctl hook TARGET_SYMBOL REPLACEMENT_SYMBOL\n"
		"cahookctl hook-at TARGET_ADDRESS REPLACEMENT_SYMBOL\n"
		"cahookctl unhook HOOK_ID\n");
}

int main(int argc, char **argv)
{
	long fd;
	long result;
	const char *command;

	if (argc < 2) {
		usage();
		return 2;
	}
	fd = cahook_syscall3(NR_OPEN, (long)"/dev/cahook", O_RDWR, 0);
	if (fd < 0) {
		print_error_number("open /dev/cahook", fd);
		return 1;
	}
	command = argv[1];

	if (string_equal(command, "info") && argc == 2) {
		struct cahook_info request;

		memory_zero(&request, sizeof(request));
		result = do_ioctl(fd, CAHOOK_IOC_INFO, &request);
		if (result < 0)
			goto ioctl_error;
		print_string("abi=");
		print_decimal(request.abi_version);
		print_string(" profile=");
		print_decimal(request.profile);
		print_string(" write=");
		print_decimal(request.write_enabled);
		print_string(" resolver=");
		print_decimal(request.resolver_ready);
		print_string(" icache=");
		print_decimal(request.icache_ready);
		print_string(" hooks=");
		print_decimal(request.active_hooks);
		print_string(" patches=");
		print_decimal(request.active_patches);
		print_string("\n");
	} else if (string_equal(command, "lookup") && argc == 3) {
		struct cahook_lookup request;

		memory_zero(&request, sizeof(request));
		if (copy_name(request.name, argv[2]))
			goto usage_error;
		result = do_ioctl(fd, CAHOOK_IOC_LOOKUP, &request);
		if (result < 0)
			goto ioctl_error;
		print_string(request.name);
		print_string("=");
		print_hex32(request.address);
		print_string("\n");
	} else if (string_equal(command, "read") && argc == 4) {
		struct cahook_mem request;

		memory_zero(&request, sizeof(request));
		if (parse_u32(argv[2], &request.address) ||
		    parse_u32(argv[3], &request.length) ||
		    !request.length || request.length > CAHOOK_DATA_MAX)
			goto usage_error;
		result = do_ioctl(fd, CAHOOK_IOC_MEM_READ, &request);
		if (result < 0)
			goto ioctl_error;
		print_hex32(request.address);
		print_string(": ");
		print_bytes(request.data, request.length);
		print_string("\n");
	} else if (string_equal(command, "write") && argc == 4) {
		struct cahook_mem request;

		memory_zero(&request, sizeof(request));
		if (parse_u32(argv[2], &request.address) ||
		    parse_hex(argv[3], request.data, CAHOOK_DATA_MAX,
			      &request.length))
			goto usage_error;
		if (unlock_writes(fd) ||
		    allow_address(fd, request.address, request.length,
				  CAHOOK_RANGE_WRITE))
			goto operation_error;
		result = do_ioctl(fd, CAHOOK_IOC_MEM_WRITE, &request);
		if (result < 0)
			goto ioctl_error;
		print_string("wrote ");
		print_hex32(request.address);
		print_string("\n");
	} else if (string_equal(command, "sym-read") && argc == 5) {
		struct cahook_symbol_mem request;

		memory_zero(&request, sizeof(request));
		if (copy_name(request.name, argv[2]) ||
		    parse_u32(argv[3], &request.offset) ||
		    parse_u32(argv[4], &request.length) ||
		    !request.length || request.length > CAHOOK_DATA_MAX)
			goto usage_error;
		result = do_ioctl(fd, CAHOOK_IOC_SYMBOL_READ, &request);
		if (result < 0)
			goto ioctl_error;
		print_hex32(request.address);
		print_string(": ");
		print_bytes(request.data, request.length);
		print_string("\n");
	} else if (string_equal(command, "sym-write") && argc == 5) {
		struct cahook_symbol_mem request;

		memory_zero(&request, sizeof(request));
		if (copy_name(request.name, argv[2]) ||
		    parse_u32(argv[3], &request.offset) ||
		    parse_hex(argv[4], request.data, CAHOOK_DATA_MAX,
			      &request.length))
			goto usage_error;
		if (unlock_writes(fd) ||
		    allow_symbol(fd, request.name, request.offset,
				 request.length, CAHOOK_RANGE_WRITE))
			goto operation_error;
		result = do_ioctl(fd, CAHOOK_IOC_SYMBOL_WRITE, &request);
		if (result < 0)
			goto ioctl_error;
		print_string("wrote ");
		print_hex32(request.address);
		print_string("\n");
	} else if (string_equal(command, "mmio-read") && argc == 3) {
		struct cahook_mmio request;

		memory_zero(&request, sizeof(request));
		if (parse_u32(argv[2], &request.physical))
			goto usage_error;
		result = do_ioctl(fd, CAHOOK_IOC_MMIO_READ, &request);
		if (result < 0)
			goto ioctl_error;
		print_string("mmio[");
		print_hex32(request.physical);
		print_string("]=");
		print_hex32(request.value);
		print_string("\n");
	} else if (string_equal(command, "mmio-rmw") && argc == 5) {
		struct cahook_mmio_rmw request;

		memory_zero(&request, sizeof(request));
		if (parse_u32(argv[2], &request.physical) ||
		    parse_u32(argv[3], &request.mask) ||
		    parse_u32(argv[4], &request.value))
			goto usage_error;
		if (unlock_writes(fd))
			goto operation_error;
		result = do_ioctl(fd, CAHOOK_IOC_MMIO_RMW, &request);
		if (result < 0)
			goto ioctl_error;
		print_string("old=");
		print_hex32(request.old_value);
		print_string(" new=");
		print_hex32(request.new_value);
		print_string("\n");
	} else if (string_equal(command, "patch") && argc == 6) {
		struct cahook_patch request;
		__u32 replacement_length;

		memory_zero(&request, sizeof(request));
		if (copy_name(request.name, argv[2]) ||
		    parse_u32(argv[3], &request.offset) ||
		    parse_hex(argv[4], request.expected, CAHOOK_PATCH_MAX,
			      &request.length) ||
		    parse_hex(argv[5], request.replacement, CAHOOK_PATCH_MAX,
			      &replacement_length) ||
		    replacement_length != request.length)
			goto usage_error;
		if (unlock_writes(fd) ||
		    allow_symbol(fd, request.name, request.offset,
				 request.length,
				 CAHOOK_RANGE_WRITE | CAHOOK_RANGE_CODE))
			goto operation_error;
		result = do_ioctl(fd, CAHOOK_IOC_PATCH_APPLY, &request);
		if (result < 0)
			goto ioctl_error;
		print_string("patch id=");
		print_decimal(request.id);
		print_string(" address=");
		print_hex32(request.address);
		print_string(" original=");
		print_bytes(request.original, request.length);
		print_string("\n");
	} else if (string_equal(command, "patch-at") && argc == 5) {
		struct cahook_patch request;
		__u32 replacement_length;

		memory_zero(&request, sizeof(request));
		if (parse_u32(argv[2], &request.address) ||
		    parse_hex(argv[3], request.expected, CAHOOK_PATCH_MAX,
			      &request.length) ||
		    parse_hex(argv[4], request.replacement, CAHOOK_PATCH_MAX,
			      &replacement_length) ||
		    replacement_length != request.length)
			goto usage_error;
		if (unlock_writes(fd) ||
		    allow_address(fd, request.address, request.length,
				  CAHOOK_RANGE_WRITE))
			goto operation_error;
		result = do_ioctl(fd, CAHOOK_IOC_PATCH_APPLY, &request);
		if (result < 0)
			goto ioctl_error;
		print_string("patch id=");
		print_decimal(request.id);
		print_string(" address=");
		print_hex32(request.address);
		print_string(" original=");
		print_bytes(request.original, request.length);
		print_string("\n");
	} else if (string_equal(command, "restore") && argc == 3) {
		struct cahook_patch request;

		memory_zero(&request, sizeof(request));
		if (parse_u32(argv[2], &request.id))
			goto usage_error;
		if (unlock_writes(fd))
			goto operation_error;
		result = do_ioctl(fd, CAHOOK_IOC_PATCH_RESTORE, &request);
		if (result < 0)
			goto ioctl_error;
		print_string("restored\n");
	} else if (string_equal(command, "hook") && argc == 4) {
		struct cahook_hook request;
		int i;

		memory_zero(&request, sizeof(request));
		if (copy_name(request.target, argv[2]) ||
		    copy_name(request.replacement, argv[3]))
			goto usage_error;
		if (unlock_writes(fd))
			goto operation_error;
		result = do_ioctl(fd, CAHOOK_IOC_HOOK_INSTALL, &request);
		if (result < 0)
			goto ioctl_error;
		print_string("hook id=");
		print_decimal(request.id);
		print_string(" target=");
		print_hex32(request.target_address);
		print_string(" replacement=");
		print_hex32(request.replacement_address);
		print_string(" original=");
		print_hex32(request.original_address);
		print_string(" words=");
		for (i = 0; i < 4; i++) {
			print_hex32(request.original_words[i]);
			print_string(i == 3 ? "\n" : ",");
		}
	} else if (string_equal(command, "hook-at") && argc == 4) {
		struct cahook_hook request;
		int i;

		memory_zero(&request, sizeof(request));
		if (parse_u32(argv[2], &request.target_address) ||
		    copy_name(request.replacement, argv[3]))
			goto usage_error;
		if (unlock_writes(fd))
			goto operation_error;
		result = do_ioctl(fd, CAHOOK_IOC_HOOK_INSTALL, &request);
		if (result < 0)
			goto ioctl_error;
		print_string("hook id=");
		print_decimal(request.id);
		print_string(" target=");
		print_hex32(request.target_address);
		print_string(" replacement=");
		print_hex32(request.replacement_address);
		print_string(" original=");
		print_hex32(request.original_address);
		print_string(" words=");
		for (i = 0; i < 4; i++) {
			print_hex32(request.original_words[i]);
			print_string(i == 3 ? "\n" : ",");
		}
	} else if (string_equal(command, "unhook") && argc == 3) {
		struct cahook_hook request;

		memory_zero(&request, sizeof(request));
		if (parse_u32(argv[2], &request.id))
			goto usage_error;
		if (unlock_writes(fd))
			goto operation_error;
		result = do_ioctl(fd, CAHOOK_IOC_HOOK_REMOVE, &request);
		if (result < 0)
			goto ioctl_error;
		print_string("unhooked\n");
	} else {
		goto usage_error;
	}

	cahook_syscall3(NR_CLOSE, fd, 0, 0);
	return 0;

ioctl_error:
	print_error_number("ioctl", result);
operation_error:
	cahook_syscall3(NR_CLOSE, fd, 0, 0);
	return 1;
usage_error:
	usage();
	cahook_syscall3(NR_CLOSE, fd, 0, 0);
	return 2;
}
