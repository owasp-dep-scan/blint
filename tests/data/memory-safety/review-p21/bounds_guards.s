/* Branches to Go runtime panics in front of a raw store through
 * (%rdi,%rsi). Only a compare of the stored index that branches to a
 * bounds-failure panic covers the store. */
.text

/* cmp of the index, branch to runtime.panicIndex: covered. */
.globl index_guard
.type index_guard, @function
index_guard:
    cmpq $16, %rsi
    jae 1f
    movb $1, (%rdi,%rsi)
    ret
1:
    call runtime.panicIndex
    ud2
.size index_guard, .-index_guard

/* cmp of the index, branch to the shift-check panic: not a bounds check. */
.globl shift_guard
.type shift_guard, @function
shift_guard:
    cmpq $64, %rsi
    jae 1f
    movb $1, (%rdi,%rsi)
    ret
1:
    call runtime.panicshift
    ud2
.size shift_guard, .-shift_guard

/* cmp of another register: the stored index is never compared. */
.globl other_length_guard
.type other_length_guard, @function
other_length_guard:
    cmpq $16, %rdx
    jae 1f
    movb $1, (%rdi,%rsi)
    ret
1:
    call runtime.panicIndex
    ud2
.size other_length_guard, .-other_length_guard

/* test, not cmp, and the panic call falls through to the store. */
.globl test_guard
.type test_guard, @function
test_guard:
    testl %esi, %esi
    je 2f
    call runtime.panicIndex
2:
    movb $1, (%rdi)
    ret
.size test_guard, .-test_guard

/* The compared index is overwritten before the store. */
.globl clobbered_guard
.type clobbered_guard, @function
clobbered_guard:
    cmpq $16, %rsi
    jae 1f
    movq %rcx, %rsi
    movb $1, (%rdi,%rsi)
    ret
1:
    call runtime.panicIndex
    ud2
.size clobbered_guard, .-clobbered_guard

.hidden runtime.panicIndex
.globl runtime.panicIndex
.type runtime.panicIndex, @function
runtime.panicIndex:
    ud2
.size runtime.panicIndex, .-runtime.panicIndex

.hidden runtime.panicshift
.globl runtime.panicshift
.type runtime.panicshift, @function
runtime.panicshift:
    ud2
.size runtime.panicshift, .-runtime.panicshift
