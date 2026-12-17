/* A raw access before an unrelated panic branch in the same block, and a
 * guard that dominates the access. The Go memory-safety gate must not
 * treat the later branch as guarding the earlier access. */
.text

.globl access_then_panic
.type access_then_panic, @function
access_then_panic:
    movb $1, (%rdi)
    testl %esi, %esi
    je 1f
    call runtime.panicIndex
1:
    ret
.size access_then_panic, .-access_then_panic

.globl guarded_access
.type guarded_access, @function
guarded_access:
    testl %esi, %esi
    je 2f
    call runtime.panicIndex
2:
    movb $1, (%rdi)
    ret
.size guarded_access, .-guarded_access

.hidden runtime.panicIndex
.globl runtime.panicIndex
.type runtime.panicIndex, @function
runtime.panicIndex:
    ud2
.size runtime.panicIndex, .-runtime.panicIndex
