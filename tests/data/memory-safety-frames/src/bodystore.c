/* The body stores a value computed in a callee-saved register into the
   buffer before the first call; the store is not a save. Built without
   call-frame information, so the prologue alone describes the frame. */
extern void use(long *);
long bt3(long a, long b) {
  long buf[3];
  long x = a * 7 + b;
  buf[0] = a; buf[1] = b; buf[2] = x;
  use(buf);
  return x * 5;
}
long bt4(long a, long b, long c) {
  long buf[6];
  long x = a * 7 + b, y = a * 3 - b, z = c * c;
  buf[0] = c; buf[1] = a; buf[2] = b; buf[3] = z; buf[4] = x; buf[5] = y;
  use(buf);
  return x * y + z;
}
