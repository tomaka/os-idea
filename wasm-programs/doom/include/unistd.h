// See `stdlib.h`.

#ifndef UNISTD_H
#define UNISTD_H

#include <stddef.h>

#define R_OK 4

int redshirt_access(const char *name);
int redshirt_open(const char *name);
int redshirt_read(int handle, void *out, size_t len);
int redshirt_seek(int handle, int offset);
#define access(name, mode) redshirt_access(name)
#define open(name, ...) redshirt_open(name)
#define read(handle, out, len) redshirt_read(handle, out, len)
#define lseek(handle, offset, whence) redshirt_seek(handle, offset)
#define write(handle, data, len) (-1)
#define close(handle) ((void)(handle))

#endif
