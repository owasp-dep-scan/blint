/* Functions whose error paths GCC moves into .cold fragments.
 *
 * The callees are external, so every call is a call the engine sees by
 * name. Build commands are in the README next to this directory.
 */

extern void report_failure(int code, int detail) __attribute__((cold));
extern int finish(int level, int value);
extern int consume(int value);

/* The unlikely branch calls report_failure(42, 7), raises level from 3
 * to 9 and rejoins the hot path, where finish(level, value) runs. */
int process(int value, int mode)
{
    int level = 3;
    if (__builtin_expect(mode == 5, 0)) {
        report_failure(42, 7);
        level = 9;
    }
    return finish(level, value + 1);
}

/* A constant argument makes GCC clone this as helper.constprop.0, a
 * function of its own that process_with_helper reaches by call. */
__attribute__((noinline)) static int helper(int value, int scale)
{
    if (__builtin_expect(scale < 0, 0)) {
        report_failure(scale, value);
    }
    return consume(value * scale) + consume(value);
}

int process_with_helper(int value)
{
    return helper(value, 4) + helper(value + 1, 4);
}
