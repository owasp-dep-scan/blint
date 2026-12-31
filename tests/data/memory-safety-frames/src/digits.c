/* Indexes into a table of 100 two-digit pairs. two_digits stays inside it
   for every number below 10000 and millions for every number below
   100000000, which they leave to their callers to check. The other
   functions can leave the table. */
#include <stdint.h>

#define LOCAL __attribute__((visibility("hidden")))
LOCAL extern const uint16_t pairs[100];
LOCAL const uint16_t pairs[100] = {0x3030, 0x3130, 0x3230};
uint16_t shown[4];

void two_digits(uint32_t n)
{
    uint32_t q = (uint16_t)n / 100u;
    shown[0] = pairs[q];
    shown[1] = pairs[(uint16_t)(n - q * 100u)];
}

void millions(uint32_t n)
{
    shown[0] = pairs[n / 1000000u];
}

void masked(uint32_t n)
{
    shown[0] = pairs[(n * 7u) & 127u];
}

void compared(uint32_t n)
{
    uint32_t rest = (n * 7u) & 0xffffu;
    shown[1] = (uint16_t)rest;
    if (rest < 300)
        shown[0] = pairs[rest];
}

void narrow_parameter(uint8_t n)
{
    shown[0] = pairs[n];
}
