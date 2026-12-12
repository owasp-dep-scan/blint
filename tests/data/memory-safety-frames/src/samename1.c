/* One of two static functions named helper, in different units. */
void g(char *p);
static __attribute__((noinline)) void helper(void) { char big[48]; g(big); g(big + 16); g(big + 32); }
void entry1(void) { helper(); }
