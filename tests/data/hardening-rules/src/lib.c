/* A tiny Android-shaped shared object. The relocation through the GOT
   below gives PT_GNU_RELRO and its .got something to cover, and the
   initialized counter gives the writable .data that follows RELRO in the
   same LOAD segment on the default (non-separate) layout. */
int shared_counter = 1;

extern int imported_value(void);

int exported_value(void) {
    shared_counter += 1;
    return shared_counter + imported_value();
}
