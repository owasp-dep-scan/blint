/* On i386 a function returning a structure in memory pops the hidden
   result pointer itself (ret $4): after the call the caller's stack
   pointer sits four bytes higher than before it. mk lives in another
   object; mk_here is in this one. */
struct big { long a, b, c, d; };
extern struct big mk(int);
extern void use(char *, long);
__attribute__((noinline, visibility("hidden"))) struct big mk_here(int n) {
  struct big b = {n, n + 1, n + 2, n + 3};
  return b;
}
long sret(int n) {
  char buf[20];
  struct big s = mk(n);
  use(buf, s.a);
  struct big t = mk(n + 1);
  use(buf + 4, t.b);
  return s.c + t.d + buf[3];
}
long sret_here(int n) {
  char buf[20];
  struct big s = mk_here(n);
  use(buf, s.a);
  struct big t = mk_here(n + 1);
  use(buf + 4, t.b);
  return s.c + t.d + buf[3];
}
