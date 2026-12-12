/* A 32-byte buffer handed to read with a 16-byte length: the length is
   what the caller asked for, not the size of the buffer. */
#include <unistd.h>
void consume(const char *p);
void use(long v);

void half_read(int fd) { char buf[32]; buf[16] = 0; read(fd, buf, 16); consume(buf); }

void half_read_use(int fd) { char buf[32]; buf[16] = 7; read(fd, buf, 16); consume(buf); use(buf[16]); }
