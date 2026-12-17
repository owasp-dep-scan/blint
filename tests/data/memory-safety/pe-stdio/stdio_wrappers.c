/* The two shapes the Windows C runtimes give the stdio functions. The UCRT
 * headers compile snprintf as an inline wrapper over vsnprintf, which calls
 * __stdio_common_vsprintf with its va_list parameter (MSVC). mingw-w64's
 * snprintf builds the va_list over its own variadic arguments and calls
 * __stdio_common_vsprintf itself. Both are written out here under their own
 * names so a /MD-shaped DLL keeps them as local functions. */
#include <stdarg.h>
#include <stddef.h>

typedef unsigned long long u64;
__declspec(dllimport) int __stdio_common_vsprintf(u64 options, char *buffer, size_t count,
                                                  const char *format, void *locale, va_list args);

__declspec(noinline) int ucrt_vsnprintf(char *buffer, size_t count, const char *format, va_list args)
{
    return __stdio_common_vsprintf(2, buffer, count, format, NULL, args);
}

__declspec(noinline) int ucrt_snprintf(char *buffer, size_t count, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    int result = ucrt_vsnprintf(buffer, count, format, args);
    va_end(args);
    return result;
}

__declspec(noinline) int mingw_snprintf(char *buffer, size_t count, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    int result = __stdio_common_vsprintf(2, buffer, count, format, NULL, args);
    va_end(args);
    return result;
}

__declspec(noinline) int ucrt_vsprintf(char *buffer, const char *format, va_list args)
{
    return __stdio_common_vsprintf(2, buffer, (size_t)-1, format, NULL, args);
}

__declspec(noinline) int ucrt_sprintf(char *buffer, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    int result = ucrt_vsprintf(buffer, format, args);
    va_end(args);
    return result;
}

__declspec(noinline) int mingw_sprintf(char *buffer, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    int result = __stdio_common_vsprintf(2, buffer, (size_t)-1, format, NULL, args);
    va_end(args);
    return result;
}

__declspec(dllexport) void bad_ucrt_sprintf_overlap(char *buf, const char *suffix)
{
    ucrt_sprintf(buf, "%s%s", buf, suffix);
}

__declspec(dllexport) void bad_mingw_sprintf_overlap(char *buf, const char *suffix)
{
    mingw_sprintf(buf, "%s%s", buf, suffix);
}

__declspec(dllexport) void good_mingw_sprintf_append(char *buf, const char *suffix)
{
    mingw_sprintf(buf, "%s%s", "prefix", suffix);
}

__declspec(dllexport) void bad_ucrt_snprintf(const char *in)
{
    char buf[16];
    ucrt_snprintf(buf, 64, "%s", in);
}

__declspec(dllexport) void bad_mingw_snprintf(const char *in)
{
    char buf[16];
    mingw_snprintf(buf, 64, "%s", in);
}

__declspec(dllexport) void good_mingw_snprintf(const char *in)
{
    char buf[16];
    mingw_snprintf(buf, sizeof(buf), "%s", in);
}
