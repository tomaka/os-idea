// Subset of the C standard library that the game uses.
//
// Rust links programs to the C standard library of WASI, but doesn't provide its headers. The
// functions that don't perform any I/O are the ones of this library. The ones that access files or
// the standard output are implemented in `src/stdio.c` and `src/main.rs`.

#ifndef STDLIB_H
#define STDLIB_H

#include <stddef.h>

void *malloc(size_t size);
void *realloc(void *ptr, size_t size);
void free(void *ptr);
int atoi(const char *s);
int abs(int n);
_Noreturn void exit(int code);

char *redshirt_getenv(const char *name);
#define getenv redshirt_getenv

#endif
