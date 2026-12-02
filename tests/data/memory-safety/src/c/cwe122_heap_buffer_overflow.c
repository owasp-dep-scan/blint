/* CWE-122: Heap-based buffer overflow. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void bad_fixed_copy(const char *userInput)
{
    char *buf = (char *)malloc(10);
    if (buf == NULL) return;
    memcpy(buf, userInput, 100); /* @expect cwe=122 kind=heap-buffer-overflow sink=memcpy */
    free(buf);
}

void bad_len_mismatch(const char *userInput)
{
    size_t n = strlen(userInput);
    char *buf = (char *)malloc(n); /* CWE-131: missing +1 for NUL */
    if (buf == NULL) return;
    strcpy(buf, userInput); /* @expect cwe=131 kind=incorrect-buffer-size sink=strcpy */
    free(buf);
}

void bad_realloc_shrink(char *userInput)
{
    char *buf = (char *)malloc(64);
    if (buf == NULL) return;
    buf = (char *)realloc(buf, 8);
    if (buf == NULL) return;
    memcpy(buf, userInput, 64); /* @expect cwe=122 kind=heap-buffer-overflow sink=memcpy */
    free(buf);
}

void good_sized(const char *userInput)
{
    size_t n = strlen(userInput) + 1;
    char *buf = (char *)malloc(n);
    if (buf == NULL) return;
    memcpy(buf, userInput, n); /* @nofinding */
    free(buf);
}

/* The terminator write at buf[len] is exactly what malloc(len + 1) sized. */
void good_terminator_write(const char *userInput)
{
    size_t len = strlen(userInput);
    char *buf = (char *)malloc(len + 1);
    if (buf == NULL) return;
    memcpy(buf, userInput, len);
    buf[len] = 0; /* @nofinding */
    free(buf);
}

void bad_terminator_write(const char *userInput)
{
    size_t len = strlen(userInput);
    char *buf = (char *)malloc(len + 1);
    if (buf == NULL) return;
    memcpy(buf, userInput, len);
    buf[len + 1] = 0; /* @expect cwe=787 kind=out-of-bounds-write sink=array-store */
    free(buf);
}

int main(int argc, char **argv)
{
    if (argc > 1)
    {
        bad_fixed_copy(argv[1]);
        bad_len_mismatch(argv[1]);
        bad_realloc_shrink(argv[1]);
        good_sized(argv[1]);
        good_terminator_write(argv[1]);
        bad_terminator_write(argv[1]);
    }
    return 0;
}
