// Exception shapes for the landing-pad truth. Every function is a C symbol, so
// the truth and the listing name it the same way under every compiler.
#include <cstddef>

extern "C" {
void may_throw(int);
int value(int);
void take(const char *);
void take2(int, const char *);
void note(int);
void release(void *);
}

struct Guard {
    int tag;
    explicit Guard(int t) : tag(t) { note(t); }
    ~Guard() { release(this); }
};

struct ErrorA { int code; };
struct ErrorB { int code; };

#define API extern "C" __attribute__((noinline, visibility("default")))

// One handler.
API int simple_catch(int x) {
    try {
        may_throw(x);
    } catch (const ErrorA &e) {
        return e.code;
    }
    return 0;
}

// Two typed handlers inside an outer one.
API int nested_catch(int x) {
    int r = 1;
    try {
        note(1);
        try {
            may_throw(x);
            r = value(x);
        } catch (const ErrorA &e) {
            note(e.code);
            r = 2;
        } catch (const ErrorB &e) {
            may_throw(e.code);
            r = 3;
        }
        may_throw(r);
    } catch (...) {
        note(4);
        r = 5;
    }
    return r;
}

// A handler that throws the same exception again.
API void rethrow(int x) {
    try {
        may_throw(x);
    } catch (...) {
        note(x);
        throw;
    }
}

// Destructors only, no handler.
API int cleanup_only(int x) {
    Guard a(1);
    may_throw(x);
    Guard b(2);
    may_throw(x + 1);
    return value(x);
}

// The call ends the program instead of unwinding.
API int no_unwind(int x) noexcept {
    Guard a(3);
    may_throw(x);
    return value(x);
}

API int catch_all(int x) {
    try {
        return value(x);
    } catch (...) {
        return -1;
    }
}

// The error path is cold, so an optimising compiler moves it away.
API int cold_split(int x) {
    int total = 0;
    for (int i = 0; i < x; i++) {
        if (__builtin_expect(value(i) == 77, 0)) {
            Guard g(i);
            take("cold path of the split function");
            may_throw(i);
            throw ErrorA{i};
        }
        total += value(total);
    }
    return total;
}

API int switch_catch(int x) {
    int r = 0;
    try {
        switch (value(x)) {
        case 0: may_throw(10); r = 11; break;
        case 1: note(12); r = 13; break;
        case 2: may_throw(14); r = 15; break;
        case 3: note(16); r = 17; break;
        case 4: may_throw(18); r = 19; break;
        case 5: note(20); r = 21; break;
        case 6: may_throw(22); r = 23; break;
        default: r = 24;
        }
    } catch (const ErrorB &e) {
        r = e.code;
    }
    return r;
}

// The string exists only in the handler. The volatile bytes keep the compiler
// from placing it in read-only data.
API void string_in_catch(int x) {
    try {
        may_throw(x);
    } catch (...) {
        volatile char s[12];
        s[0] = 'c'; s[1] = 'a'; s[2] = 'u'; s[3] = 'g'; s[4] = 'h'; s[5] = 't';
        s[6] = '-'; s[7] = 'p'; s[8] = 'a'; s[9] = 'd'; s[10] = 0;
        take(const_cast<const char *>(s));
    }
}

// The argument of a call in a handler, and a flag that only a handler changes.
API int flag_in_catch(int x) {
    int failed = 0;
    try {
        may_throw(x);
    } catch (...) {
        failed = 1;
        take2(4242, "text passed by the handler");
    }
    if (failed)
        note(99);
    return failed;
}

// No table at all.
API int plain(int x) {
    return value(x) + 1;
}
