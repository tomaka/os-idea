// Functions of `include/stdio.h` that can't be written in Rust, as they have a variable number of
// parameters.

#include <stdio.h>
#include <string.h>

// Implemented in `main.rs`.
void redshirt_print(const char *text, size_t len);

int redshirt_vfprintf(FILE *file, const char *format, va_list args)
{
    char buffer[1024];
    vsnprintf(buffer, sizeof(buffer), format, args);
    redshirt_print(buffer, strlen(buffer));
    return 0;
}

int redshirt_fprintf(FILE *file, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    redshirt_vfprintf(file, format, args);
    va_end(args);
    return 0;
}

int redshirt_printf(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    redshirt_vfprintf(stdout, format, args);
    va_end(args);
    return 0;
}
