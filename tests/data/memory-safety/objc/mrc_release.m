/* Manual reference counting with a balanced -retain/-release pair before
 * the last -release, compiled with selector stubs so each send is a call
 * to objc_msgSend$<selector>. Each function is correct: the object stays
 * alive until its last -release. */
#import <Foundation/Foundation.h>

@interface TNSBox : NSObject {
@public
    int value;
}
@end
@implementation TNSBox
@end

__attribute__((noinline)) int good_copy_retain_release(TNSBox *x)
{
    TNSBox *c = [x copy];
    [c retain];
    [c release];
    int r = c->value;
    [c release];
    return r;
}

__attribute__((noinline)) int good_alloc_retain_release(void)
{
    TNSBox *b = [TNSBox alloc];
    [b retain];
    [b release];
    b->value = 3;
    int r = b->value;
    [b release];
    return r;
}
