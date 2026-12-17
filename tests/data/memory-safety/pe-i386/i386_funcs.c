/* Functions reachable only through a table, so no call names them: the
 * i386 PE discovery has to find their starts from the code itself. */
typedef int (*op_t)(int, int);
volatile int sink;

__attribute__((noinline)) static int fp_leaf(int a, int b) { return a * 3 + b; }
__attribute__((noinline)) static int fp_calls(int a, int b)
{
    sink = a;
    sink = b;
    return fp_leaf(a, b) + sink;
}
__attribute__((noinline)) static int fp_loop(int a, int b)
{
    int s = 0;
    for (int i = 0; i < a; i++) s += i ^ b;
    sink = s;
    return s;
}
__attribute__((noinline)) static int fp_many(int a, int b)
{
    int x[16];
    for (int i = 0; i < 16; i++) x[i] = a + i * b;
    sink = x[b & 15];
    return x[a & 15] + sink;
}
__attribute__((noinline)) static int fp_tail(int a, int b) { sink = a; return fp_loop(b, a); }

static op_t table[] = {fp_leaf, fp_calls, fp_loop, fp_many, fp_tail};

__declspec(dllexport) int entry(int which, int a, int b) { return table[which % 5](a, b); }
