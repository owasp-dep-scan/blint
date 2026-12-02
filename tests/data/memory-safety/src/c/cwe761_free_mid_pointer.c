/* CWE-761 / CWE-590 / CWE-762: Free of a pointer not at the start of buffer,
 * free of non-heap memory and mismatched allocator. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void bad_free_offset(const char *userInput)
{
    char *p = (char *)malloc(64);
    if (p == NULL) return;
    strncpy(p, userInput, 63);
    p[63] = 0;
    p = p + 4;
    free(p); /* @expect cwe=761 kind=free-of-mid-pointer */
}

void bad_free_static(void)
{
    static char buf[64];
    free(buf); /* @expect cwe=590 kind=free-of-non-heap */
}

void bad_free_string_literal(void)
{
    char *p = "literal";
    free(p); /* @expect cwe=590 kind=free-of-non-heap */
}

void bad_double_close(const char *path)
{
    FILE *f = fopen(path, "r");
    if (f == NULL) return;
    fclose(f);
    fclose(f); /* @expect cwe=1341 kind=double-close */
}

void good_free_original(const char *userInput)
{
    char *p = (char *)malloc(64);
    char *cursor;
    if (p == NULL) return;
    strncpy(p, userInput, 63);
    cursor = p + 4;
    (void)cursor;
    free(p); /* @nofinding */
}

int main(int argc, char **argv)
{
    if (argc > 1)
    {
        bad_free_offset(argv[1]);
        bad_double_close(argv[1]);
        good_free_original(argv[1]);
    }
    bad_free_static();
    bad_free_string_literal();
    return 0;
}
