/* Thread-local objects: .tbss names addresses the next section also
   holds, and a TLS symbol's value is an offset into the TLS block. */
__thread char tbuf[16];
__thread int tdat = 5;
char gbuf[64];
char *const ptrs[16] = {gbuf, gbuf + 1, gbuf + 2};
char *dptrs[16] = {gbuf, gbuf + 1, gbuf + 2};
char *g2(int i) { tbuf[i] = (char)tdat; return ptrs[i] + (long)dptrs[i]; }
