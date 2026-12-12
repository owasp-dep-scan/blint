/* An always-inlined callee's 32-byte local may share the frame slot of
   an outer block's 16-byte local; the debug information describes the
   inlined one through its abstract origin. */
extern void use(char *);
static inline __attribute__((always_inline)) long inner(long v) {
  char big[32];
  big[16] = (char)v;
  use(big);
  return big[16];
}
long outer(long v, int c) {
  long r = 0;
  {
    char small[16];
    small[0] = (char)v;
    use(small);
    r += small[0];
  }
  r += inner(v);
  return r;
}
