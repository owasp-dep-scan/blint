/* buf sits below the saved registers with nothing verifying its size;
   a callee given its address may reach as far as the spill-slot rule
   allows. */
extern void use(char *);
extern long other(long);
long esc(long v) {
  char buf[24];
  long w = other(v);
  use(buf);
  return w + buf[0];
}
