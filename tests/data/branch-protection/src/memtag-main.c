int compute(int base);
int base_value(void);
void _start(void) __attribute__((noreturn));
void _start(void) {
  long r = compute(base_value());
  __asm__ volatile("mov x0, x8\nmov x8, #93\nsvc #0" :: "r"(r) : "x0", "x8");
  __builtin_unreachable();
}
