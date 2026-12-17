/* ARC build of allocations whose release the compiler inserts; none is leaked. */
#import <Foundation/Foundation.h>
volatile int sink;
@interface LBox : NSObject { @public int value; }
@end
@implementation LBox
@end
__attribute__((noinline)) void good_arc_scope(void){ LBox *b=[[LBox alloc] init]; b->value=1; sink=b->value; }
__attribute__((noinline)) LBox *good_arc_return(void){ LBox *b=[[LBox alloc] init]; b->value=1; return b; }
__attribute__((noinline)) void good_arc_copy(LBox *x){ LBox *c=[x copy]; sink=c->value; }
