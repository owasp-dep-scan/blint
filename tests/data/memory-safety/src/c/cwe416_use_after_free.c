/* CWE-416: Use after free, direct and via a second function. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void bad_direct(void)
{
    char *p = (char *)malloc(32);
    if (p == NULL) return;
    strcpy(p, "hello");
    free(p);
    printf("%s\n", p); /* @expect cwe=416 kind=use-after-free */
}

static void release(char *p)
{
    free(p);
}

void bad_interprocedural(void)
{
    char *p = (char *)malloc(32);
    if (p == NULL) return;
    release(p);
    p[0] = 'x'; /* @expect cwe=416 kind=use-after-free interprocedural=true */
}

void bad_conditional(int flag)
{
    char *p = (char *)malloc(32);
    if (p == NULL) return;
    if (flag)
    {
        free(p);
    }
    p[0] = 'a'; /* @expect cwe=416 kind=use-after-free path-sensitive=true */
}

void bad_loop(void)
{
    char *p = (char *)malloc(32);
    int i;
    if (p == NULL) return;
    for (i = 0; i < 3; i++)
    {
        printf("%c", p[0]); /* @expect cwe=416 kind=use-after-free loop-carried=true */
        free(p); /* @expect cwe=415 kind=double-free loop-carried=true */
    }
}

void good_nulled(void)
{
    char *p = (char *)malloc(32);
    if (p == NULL) return;
    free(p);
    p = NULL;
    if (p != NULL)
    {
        p[0] = 'a'; /* @nofinding */
    }
}

int main(void)
{
    bad_direct();
    bad_interprocedural();
    bad_conditional(1);
    bad_loop();
    good_nulled();
    return 0;
}
