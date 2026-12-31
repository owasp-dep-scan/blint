int asm_helper(int);
int (*volatile asm_pointer)(int) = asm_helper;
