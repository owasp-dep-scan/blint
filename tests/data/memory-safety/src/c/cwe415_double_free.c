/* CWE-415: Double free. */
#include <stdlib.h>
#include <stdio.h>

void bad_direct(void)
{
    char *p = (char *)malloc(16);
    if (p == NULL) return;
    free(p);
    free(p); /* @expect cwe=415 kind=double-free */
}

void bad_branch(int flag)
{
    char *p = (char *)malloc(16);
    if (p == NULL) return;
    if (flag)
    {
        free(p);
    }
    free(p); /* @expect cwe=415 kind=double-free path-sensitive=true */
}

static void cleanup(char *p)
{
    free(p);
}

void bad_interprocedural(void)
{
    char *p = (char *)malloc(16);
    if (p == NULL) return;
    cleanup(p);
    free(p); /* @expect cwe=415 kind=double-free interprocedural=true */
}

void bad_error_path(int n)
{
    char *p = (char *)malloc(n);
    if (p == NULL) return;
    if (n < 0)
    {
        free(p);
        /* missing return */
    }
    free(p); /* @expect cwe=415 kind=double-free error-path=true */
}

void good_single(void)
{
    char *p = (char *)malloc(16);
    if (p == NULL) return;
    free(p);
    p = NULL;
    free(p); /* @nofinding free(NULL) is a no-op */
}

int main(void)
{
    bad_direct();
    bad_branch(1);
    bad_interprocedural();
    bad_error_path(-1);
    good_single();
    return 0;
}
