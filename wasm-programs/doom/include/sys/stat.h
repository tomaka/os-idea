// See `stdlib.h`.

#ifndef SYS_STAT_H
#define SYS_STAT_H

struct stat {
    int st_size;
};

int redshirt_file_size(int handle);
#define fstat(handle, out) (((out)->st_size = redshirt_file_size(handle)) == -1 ? -1 : 0)
#define mkdir(name, mode) ((void)0)

#endif
