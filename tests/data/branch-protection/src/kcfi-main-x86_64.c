int pick(int which, int v);
void _start(void) __attribute__((noreturn));
void _start(void) {
  long r = pick(1, 6);
  __asm__ volatile("movq %0, %%rdi\nmovq $60, %%rax\nsyscall" :: "r"(r) : "rdi", "rax");
  __builtin_unreachable();
}
