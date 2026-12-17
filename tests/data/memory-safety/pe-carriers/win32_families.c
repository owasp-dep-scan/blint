/* Win32 allocator families, written for the blint memory-safety tests
 * (MIT). The DLL imports kernel32.dll and oleaut32.dll and links no C
 * runtime. Every free is an ordinary call (the store to `sink` after it
 * keeps clang from turning it into a tail jump).
 *
 * Cross-family releases (HEAP-005): bad_heap_to_local, bad_local_to_heap,
 * bad_virtual_to_heap, bad_sysstring_to_local.
 * Same family, released twice (HEAP-002): bad_local_double,
 * bad_virtual_release_twice.
 * Silent: good_local_to_global (Local and Global are one family),
 * good_local_free_unchecked (LocalFree ignores NULL),
 * good_virtual_decommit_then_release (MEM_DECOMMIT keeps the region),
 * good_sysstring (SysFreeString of its own allocation). */
typedef void *HANDLE;
typedef unsigned long DWORD;
typedef unsigned long long SIZE_T;
typedef int BOOL;
typedef unsigned int UINT;
typedef unsigned short WCHAR;
#define MEM_COMMIT 0x00001000
#define MEM_RESERVE 0x00002000
#define MEM_DECOMMIT 0x00004000
#define MEM_RELEASE 0x00008000
#define PAGE_READWRITE 0x04
__declspec(dllimport) void *__stdcall HeapAlloc(HANDLE heap, DWORD flags, SIZE_T bytes);
__declspec(dllimport) BOOL __stdcall HeapFree(HANDLE heap, DWORD flags, void *mem);
__declspec(dllimport) void *__stdcall LocalAlloc(UINT flags, SIZE_T bytes);
__declspec(dllimport) void *__stdcall LocalFree(void *mem);
__declspec(dllimport) void *__stdcall GlobalFree(void *mem);
__declspec(dllimport) void *__stdcall VirtualAlloc(void *addr, SIZE_T size, DWORD type, DWORD protect);
__declspec(dllimport) BOOL __stdcall VirtualFree(void *addr, SIZE_T size, DWORD type);
__declspec(dllimport) WCHAR *__stdcall SysAllocString(const WCHAR *src);
__declspec(dllimport) void __stdcall SysFreeString(WCHAR *str);

volatile int sink;

__declspec(dllexport) __declspec(noinline) void bad_heap_to_local(HANDLE heap)
{
    char *p = HeapAlloc(heap, 0, 64);
    LocalFree(p);
    sink = 1;
}

__declspec(dllexport) __declspec(noinline) void bad_local_to_heap(HANDLE heap)
{
    char *p = LocalAlloc(0, 64);
    HeapFree(heap, 0, p);
    sink = 1;
}

__declspec(dllexport) __declspec(noinline) void bad_virtual_to_heap(HANDLE heap)
{
    char *p = VirtualAlloc(0, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    HeapFree(heap, 0, p);
    sink = 1;
}

__declspec(dllexport) __declspec(noinline) void bad_sysstring_to_local(const WCHAR *src)
{
    WCHAR *s = SysAllocString(src);
    LocalFree(s);
    sink = 1;
}

__declspec(dllexport) __declspec(noinline) void bad_local_double(void)
{
    char *p = LocalAlloc(0, 64);
    LocalFree(p);
    LocalFree(p);
    sink = 1;
}

__declspec(dllexport) __declspec(noinline) void bad_virtual_release_twice(void)
{
    char *p = VirtualAlloc(0, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    VirtualFree(p, 0, MEM_RELEASE);
    VirtualFree(p, 0, MEM_RELEASE);
    sink = 1;
}

__declspec(dllexport) __declspec(noinline) void good_local_to_global(void)
{
    char *p = LocalAlloc(0, 64);
    GlobalFree(p);
    sink = 1;
}

__declspec(dllexport) __declspec(noinline) void good_local_free_unchecked(void)
{
    LocalFree(LocalAlloc(0, 64));
    sink = 1;
}

__declspec(dllexport) __declspec(noinline) void good_virtual_decommit_then_release(void)
{
    char *p = VirtualAlloc(0, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    VirtualFree(p, 4096, MEM_DECOMMIT);
    VirtualFree(p, 0, MEM_RELEASE);
    sink = 1;
}

__declspec(dllexport) __declspec(noinline) void good_sysstring(const WCHAR *src)
{
    WCHAR *s = SysAllocString(src);
    SysFreeString(s);
    sink = 1;
}
