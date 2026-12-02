/* CWE-562 / CWE-825: Return of stack variable address and dangling use. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

char *bad_return_local(void)
{
    char buf[32];
    strcpy(buf, "hello");
    return buf; /* @expect cwe=562 kind=return-stack-address */
}

int *bad_return_local_int(void)
{
    int x = 42;
    return &x; /* @expect cwe=562 kind=return-stack-address */
}

static char **g_escape;

void bad_escape_via_global(void)
{
    char buf[32];
    g_escape = (char **)&buf; /* @expect cwe=562 kind=stack-address-escape */
}

void bad_free_stack(void)
{
    char buf[32];
    free(buf); /* @expect cwe=590 kind=free-of-non-heap */
}

char *good_heap(void)
{
    char *p = (char *)malloc(32);
    if (p == NULL) return NULL;
    strcpy(p, "hello");
    return p; /* @nofinding */
}

int main(void)
{
    printf("%s\n", bad_return_local());
    printf("%d\n", *bad_return_local_int());
    bad_escape_via_global();
    bad_free_stack();
    free(good_heap());
    return 0;
}
