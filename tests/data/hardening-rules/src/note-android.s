/* The .note.android.ident note bionic's linker reads and LIEF's
   is_targeting_android detects: NT_ANDROID_TYPE_IDENT (1) with the
   "Android" name, an API level and the NDK version. The layout follows
   the NDK's crtbrand.so: 4-byte words, name padded to a 4-byte multiple. */
.section .note.android.ident,"a",@note
.balign 8
.long 2f - 1f                 /* namesz */
.long 4f - 3f                 /* descsz */
.long 1                       /* NT_ANDROID_TYPE_IDENT */
1:
.asciz "Android"
2:
.balign 4
3:
.long 35                      /* target API level */
.long 28000000                /* NDK r28 version stamp */
4:
.balign 8
