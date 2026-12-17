unsigned long f(unsigned long a, unsigned long b){ unsigned long r; __asm__ volatile("dmtc2 %1, 0x48\n\tdmfc2 %0, 0x48" : "=r"(r) : "r"(a)); return r + b; }
