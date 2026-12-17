/* Objective-C and Swift runtime allocator families, compiled with manual
 * reference counting and selector stubs so each send is a call to
 * objc_msgSend$<selector>, written for the blint memory-safety tests
 * (MIT). The Swift runtime entry points are declared here and linked from
 * libswiftCore.
 *
 * bad_alloc_then_free: an +alloc result released by free() (HEAP-005).
 * bad_dealloc_twice: -dealloc sent twice to one object (HEAP-002).
 * bad_slow_alloc_then_free: swift_slowAlloc storage released by free()
 * (HEAP-005).
 * bad_slow_dealloc_twice: swift_slowDealloc called twice (HEAP-002).
 * good_alloc_dealloc and good_slow_alloc_dealloc release once through
 * their own family. */
#import <Foundation/Foundation.h>
#include <stdlib.h>

extern void *swift_slowAlloc(size_t size, size_t alignMask);
extern void swift_slowDealloc(void *ptr, size_t size, size_t alignMask);

volatile int sink;

@interface TRFBox : NSObject
@end
@implementation TRFBox
@end

__attribute__((noinline)) void bad_alloc_then_free(void)
{
    TRFBox *b = [TRFBox alloc];
    free(b);
    sink = 1;
}

__attribute__((noinline)) void bad_dealloc_twice(void)
{
    TRFBox *b = [TRFBox alloc];
    [b dealloc];
    [b dealloc];
    sink = 1;
}

__attribute__((noinline)) void good_alloc_dealloc(void)
{
    TRFBox *b = [TRFBox alloc];
    [b dealloc];
    sink = 1;
}

__attribute__((noinline)) void bad_slow_alloc_then_free(void)
{
    void *p = swift_slowAlloc(64, 7);
    free(p);
    sink = 1;
}

__attribute__((noinline)) void bad_slow_dealloc_twice(void)
{
    void *p = swift_slowAlloc(64, 7);
    swift_slowDealloc(p, 64, 7);
    swift_slowDealloc(p, 64, 7);
    sink = 1;
}

__attribute__((noinline)) void good_slow_alloc_dealloc(void)
{
    void *p = swift_slowAlloc(64, 7);
    swift_slowDealloc(p, 64, 7);
    sink = 1;
}
