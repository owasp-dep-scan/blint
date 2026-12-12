/* g gets the end pointer of b, which is also &a[0] when a sits just
   above b; g may write b[3] through end[-1]. */
void g(int *end);
void use(long v);
void use2(int *p);
void end_ptr2(void) {
  int a[4];
  int b[4];
  b[0] = 9;
  use2(a);
  g(b + 4);
  use(b[0]);
}
