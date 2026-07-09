#ifndef CAHOOKD_H
#define CAHOOKD_H

#include <sys/types.h>

pid_t cahookd_launch_inject(const char *lib_path, char *const argv[],
			    unsigned long *handle_out);

#endif /* CAHOOKD_H */
