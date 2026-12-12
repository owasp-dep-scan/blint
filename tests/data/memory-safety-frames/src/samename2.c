/* The other static helper, with different locals. */
void g(char *p);
static __attribute__((noinline)) void helper(void) { char small[16]; char tag[16]; g(small); g(tag); }
void entry2(void) { helper(); }
