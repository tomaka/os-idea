// See `stdlib.h`.

#ifndef STDIO_H
#define STDIO_H

#include <stdarg.h>
#include <stddef.h>

int sprintf(char *out, const char *format, ...);
int vsnprintf(char *out, size_t len, const char *format, va_list args);
int sscanf(const char *s, const char *format, ...);

// Only the standard outputs can be written to. `fopen` always fails.
typedef struct redshirt_file FILE;
#define stdout ((FILE *)1)
#define stderr ((FILE *)2)
#define SEEK_SET 0
#define SEEK_END 2

int redshirt_printf(const char *format, ...);
int redshirt_fprintf(FILE *file, const char *format, ...);
int redshirt_vfprintf(FILE *file, const char *format, va_list args);
#define printf redshirt_printf
#define fprintf redshirt_fprintf
#define vfprintf redshirt_vfprintf

#define fopen(name, mode) ((FILE *)NULL)
#define fclose(file) ((void)(file))
#define feof(file) 1
#define fscanf(file, ...) 0
#define fread(out, size, count, file) 0
#define fseek(file, offset, whence) ((void)(file))
#define ftell(file) 0
#define setbuf(file, buffer) ((void)0)
#define getchar() 0

#endif
