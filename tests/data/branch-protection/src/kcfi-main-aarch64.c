int pick(int which, int v);
void _start(void) __attribute__((noreturn));
void _start(void) {
  long r = pick(1, 6);
  __asm__ volatile("mov x8, #93\nsvc #0" :: "r"(r) : "x0", "x8");
  __builtin_unreachable();
}
