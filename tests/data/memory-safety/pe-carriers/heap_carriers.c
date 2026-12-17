/* Win32 heap calls whose import slot travels in a register, written for
 * the blint memory-safety tests (MIT). The DLL imports kernel32.dll alone
 * and links no C runtime.
 *
 * bad_heap_double_free: clang -O1 loads the HeapFree slot once into the
 * callee-saved rbx and calls through it twice; the store to `sink` keeps
 * both calls ordinary calls.
 * bad_heap_double_free_tail: the second HeapFree becomes a tail jump
 * through rax, a copy of rbx.
 * good_heap_free: one HeapFree, a tail jump that reads the import slot.
 * bad_heap_local_free: a HeapAlloc block handed to LocalFree through a
 * tail jump that reads the import slot. */
typedef void *HANDLE;
typedef unsigned long DWORD;
typedef unsigned long long SIZE_T;
typedef int BOOL;
__declspec(dllimport) void *__stdcall HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL __stdcall HeapFree(HANDLE heap, DWORD flags, void *mem);
__declspec(dllimport) void *__stdcall LocalFree(void *mem);

volatile int sink;

__declspec(dllexport) __declspec(noinline) void bad_heap_double_free(HANDLE heap)
{
    char *p = HeapAlloc(heap, 0, 64);
    HeapFree(heap, 0, p);
    HeapFree(heap, 0, p);
    sink = 1;
}

__declspec(dllexport) __declspec(noinline) void bad_heap_double_free_tail(HANDLE heap)
{
    char *p = HeapAlloc(heap, 0, 64);
    HeapFree(heap, 0, p);
    HeapFree(heap, 0, p);
}

__declspec(dllexport) __declspec(noinline) void good_heap_free(HANDLE heap)
{
    char *p = HeapAlloc(heap, 0, 64);
    HeapFree(heap, 0, p);
}

__declspec(dllexport) __declspec(noinline) void bad_heap_local_free(HANDLE heap)
{
    char *p = HeapAlloc(heap, 0, 64);
    LocalFree(p);
}
