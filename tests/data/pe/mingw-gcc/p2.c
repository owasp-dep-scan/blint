#include <stdio.h>
#include <string.h>
int main(int argc, char **argv) {
  char buf[64];
  strcpy(buf, argv[0]);
  puts("helper.dll is missing");
  puts(buf);
  return 0;
}
