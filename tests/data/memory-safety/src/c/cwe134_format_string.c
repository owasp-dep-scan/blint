/* CWE-134: Uncontrolled format string. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

void bad_printf(const char *userInput)
{
    printf(userInput); /* @expect cwe=134 kind=format-string sink=printf */
}

void bad_fprintf(const char *userInput)
{
    fprintf(stderr, userInput); /* @expect cwe=134 kind=format-string sink=fprintf */
}

void bad_snprintf(const char *userInput)
{
    char buf[64];
    snprintf(buf, sizeof(buf), userInput); /* @expect cwe=134 kind=format-string sink=snprintf */
}

void bad_syslog(const char *userInput)
{
    syslog(LOG_INFO, userInput); /* @expect cwe=134 kind=format-string sink=syslog */
}

void good_literal_format(const char *userInput)
{
    printf("%s\n", userInput); /* @nofinding */
}

int main(int argc, char **argv)
{
    if (argc > 1)
    {
        bad_printf(argv[1]);
        bad_fprintf(argv[1]);
        bad_snprintf(argv[1]);
        bad_syslog(argv[1]);
        good_literal_format(argv[1]);
    }
    return 0;
}
