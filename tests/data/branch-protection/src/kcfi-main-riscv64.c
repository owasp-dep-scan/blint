int pick(int which, int v);
void _start(void) __attribute__((noreturn));
void _start(void) {
  long r = pick(1, 6);
  __asm__ volatile("li a7, 93\necall" :: "r"(r) : "a0", "a7");
  __builtin_unreachable();
}
