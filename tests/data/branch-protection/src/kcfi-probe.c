static int addone(int v) { return v + 1; }
static int twice(int v) { return v * 2; }
int pick(int which, int v) {
  int (*f)(int) = which ? addone : twice;
  return f(v);
}
