/* A compiled Objective-C library whose @selector references live in
 * __objc_selrefs. The selector strings are the ones the test resolves. */
#import <Foundation/Foundation.h>

@interface TNSProbe : NSObject
@end
@implementation TNSProbe
@end

#define TNS_SELECTOR_FN(name, sel) \
    __attribute__((noinline)) SEL tns_sel_##name(void) { return @selector(sel); }

TNS_SELECTOR_FN(alloc, alloc)
TNS_SELECTOR_FN(release, release)
TNS_SELECTOR_FN(dealloc, dealloc)
TNS_SELECTOR_FN(autorelease, autorelease)
TNS_SELECTOR_FN(copy, copy)

__attribute__((noinline)) id probe_alloc(void)
{
    TNSProbe *p = [[TNSProbe alloc] init];
    return p;
}

__attribute__((noinline)) void probe_release(id p)
{
    [(TNSProbe *)p release];
}
