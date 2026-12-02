// CWE-762: Mismatched memory management routines - storage released by a routine of a
// different family than the one that allocated it.
#include <cstdlib>
#include <cstring>

void bad_free_of_new(void)
{
    int *p = new int(4);
    std::free(p); // @expect cwe=762 kind=mismatched-free
}

void bad_delete_of_malloc(void)
{
    char *p = static_cast<char *>(std::malloc(8));
    if (p == nullptr) return;
    delete p; // @expect cwe=762 kind=mismatched-free
}

void good_new_delete(void)
{
    int *p = new int(4);
    delete p; // @nofinding
}

void good_malloc_free(void)
{
    char *p = static_cast<char *>(std::malloc(8));
    std::free(p); // @nofinding
}
