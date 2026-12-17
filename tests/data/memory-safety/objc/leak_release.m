/* Release paths for the HEAP-008 leak tests: an allocation freed on one branch and handed to a
 * reference-count call (or the swift runtime) on the other is not leaked, one the else branch
 * ignores is. Built with -fno-objc-arc -fobjc-msgsend-selector-stubs and linked to libswiftCore. */
#import <Foundation/Foundation.h>
volatile int sink;
extern void *swift_slowAlloc(unsigned long, unsigned long);
extern void swift_slowDealloc(void *, unsigned long, unsigned long);
extern void swift_release(void *);
extern void *objc_autorelease(void *);
extern void objc_release(void *);
extern void objc_storeStrong(void **, void *);
void *keep;
@interface RBox : NSObject { @public int value; }
@end
@implementation RBox
@end
// leaked on the else path, deallocated on the other
__attribute__((noinline)) void bad_objc_leak_on_else(int c){ RBox *b=[RBox alloc]; if(c){ [b dealloc]; } else { sink=1; } }
// released through -release on one path, -dealloc on the other
__attribute__((noinline)) void good_objc_release_else(int c){ RBox *b=[RBox alloc]; if(c){ [b dealloc]; } else { [b release]; } }
__attribute__((noinline)) void good_objc_autorelease_else(int c){ RBox *b=[RBox alloc]; if(c){ [b dealloc]; } else { [b autorelease]; } }
__attribute__((noinline)) void good_objc_release_fn(int c){ RBox *b=[RBox alloc]; if(c){ [b dealloc]; } else { objc_release(b); } }
__attribute__((noinline)) void good_objc_autorelease_fn(int c){ RBox *b=[RBox alloc]; if(c){ [b dealloc]; } else { objc_autorelease(b); } }
__attribute__((noinline)) void good_swift_release_else(int c){ void *p=swift_slowAlloc(64,7); if(c){ swift_slowDealloc(p,64,7); } else { swift_release(p); } }
__attribute__((noinline)) void good_store_strong_else(int c){ RBox *b=[RBox alloc]; if(c){ [b dealloc]; } else { objc_storeStrong((void**)&keep, b); } }
__attribute__((noinline)) void bad_swift_leak_on_else(int c){ void *p=swift_slowAlloc(64,7); if(c){ swift_slowDealloc(p,64,7); } else { sink=2; } }
