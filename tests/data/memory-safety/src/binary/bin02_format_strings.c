/* Format strings in a binary.
 *
 * A safe call passes a pointer into read-only data as the format argument. A
 * defect passes a pointer that came from a parameter or the heap. The good
 * twins include a format chosen from a constant table, which a detector that
 * only accepts direct rodata addresses would report wrongly. */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void bad_printf_param(const char *msg)
{
    printf(msg); /* @expect cwe=134 kind=format-string sink=printf */
}

void good_printf_literal(const char *msg)
{
    printf("%s", msg); /* @nofinding */
}

void bad_fprintf_param(FILE *fp, const char *msg)
{
    fprintf(fp, msg); /* @expect cwe=134 kind=format-string sink=fprintf */
}

void bad_snprintf_param(char *out, size_t n, const char *msg)
{
    snprintf(out, n, msg); /* @expect cwe=134 kind=format-string sink=snprintf */
}

static const char *const formats[] = {"%d\n", "%x\n", "%o\n"};

void good_printf_const_table(unsigned which, int value)
{
    printf(formats[which % 3], value); /* @nofinding */
}

void good_printf_const_select(int hex, int value)
{
    const char *fmt = hex ? "%x\n" : "%d\n";
    printf(fmt, value); /* @nofinding */
}

/* A logging wrapper: the format is the wrapper's parameter, so the defect is
 * in whichever caller passes data instead of a literal. */
__attribute__((format(printf, 1, 2))) void log_message(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap); /* @nofinding */
    va_end(ap);
}

void bad_log_param(const char *user)
{
    log_message(user); /* @expect cwe=134 kind=format-string sink=log_message needs=interproc */
}

void good_log_literal(const char *user)
{
    log_message("user=%s\n", user); /* @nofinding */
}

void bad_printf_heap_copy(const char *msg)
{
    char *copy = strdup(msg);
    if (copy == NULL)
        return;
    printf(copy); /* @expect cwe=134 kind=format-string sink=printf needs=dataflow */
    free(copy);
}
