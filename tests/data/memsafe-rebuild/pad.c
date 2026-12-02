/*
 * Linked in front of a memory-safety fixture to move every function of that
 * fixture to another address without changing its code.
 */
int rebuild_padding_checksum(const unsigned char *data, int length)
{
    int sum = 0;
    for (int i = 0; i < length; i++)
        sum = sum * 33 + data[i];
    return sum;
}

int rebuild_padding_mix(int a, int b)
{
    return (a << 3) ^ (b >> 2) ^ (a * 17 + b);
}
