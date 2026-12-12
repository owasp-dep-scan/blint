/* A callee given an address inside a frame object may reach all of it. */
void g(int *mid);
void gs(long *pb);
void use(long v);
struct pair { long a; long b; };

/* g receives &a[4] and may write a[0..3] through it. */
void mid_array(void) { int a[8]; a[0] = 5; a[4] = 1; g(&a[4]); use(a[0]); }

/* gs receives &s.b and may reach s.a the way container_of does. */
void field_addr(void) { struct pair s; s.a = 7; s.b = 1; gs(&s.b); use(s.a); }

/* g receives the end pointer and may write backwards from it. */
void end_ptr(void) { int a[4]; a[3] = 9; a[0] = 3; g(a + 4); use(a[3]); }
