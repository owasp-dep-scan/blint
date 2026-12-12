/* big is a 64-byte table and head an alias naming its first 4 bytes, the
   shape assemblers and some runtimes emit for a structure and its first
   member. tail_obj sits alone in its own section. */
__asm__(".data\n.globl big\n.type big,@object\n.size big,64\n.globl head\n.type head,@object\n.size head,4\nbig:\nhead:\n.zero 64\n");
extern char big[64];
char *get(void) { return big; }
static char tail_obj[24] __attribute__((used, section(".data.last")));
char *get_tail(void) { return tail_obj; }
