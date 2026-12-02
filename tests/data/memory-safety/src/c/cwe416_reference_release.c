/* CWE-416: Use of an object after the last reference to it was released.
 *
 * Three release shapes real projects use: a plain ref/unref pair, a kref-style
 * put with a release callback written the way the kernel writes it
 * (container_of from the embedded count), and a Py_DECREF-style macro that
 * calls a dealloc function when the count reaches zero. A use after the
 * release of the only owned reference is a defect; a borrowed reference or a
 * balanced acquire and release is not. */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* ---- a plain ref/unref pair ---- */
typedef struct obj {
    char *name;
    int refs;
} obj_t;

obj_t *obj_new(const char *name)
{
    obj_t *o = (obj_t *)calloc(1, sizeof(*o));
    if (o == NULL) return NULL;
    o->name = strdup(name);
    o->refs = 1;
    return o;
}

void obj_ref(obj_t *o)
{
    o->refs++;
}

void obj_unref(obj_t *o)
{
    if (--o->refs == 0) {
        free(o->name);
        free(o);
    }
}

/* ---- a kref-style put with a release callback ---- */
typedef struct {
    int refcount;
} kref_t;

typedef struct kobj {
    kref_t ref;
    char *name;
} kobj_t;

void kfree(const void *objp);

#define container_of(ptr, type, member) \
    ((type *)(void *)((char *)(ptr) - offsetof(type, member)))

static void kobj_release(kref_t *kref)
{
    kobj_t *o = container_of(kref, kobj_t, ref);
    kfree(o->name);
    kfree(o);
}

int kref_put(kref_t *kref, void (*release)(kref_t *kref))
{
    if (--kref->refcount == 0) {
        release(kref);
        return 1;
    }
    return 0;
}

/* ---- a Py_DECREF-style macro ---- */
typedef struct pyobject {
    long ob_refcnt;
    char *ob_type_name;
} pyobject_t;

static void pyobject_dealloc(pyobject_t *o)
{
    free(o->ob_type_name);
    free(o);
}

#define Py_DECREF(op)                                   \
    do {                                                \
        if (--((pyobject_t *)(op))->ob_refcnt == 0)     \
            pyobject_dealloc((pyobject_t *)(op));       \
    } while (0)

void bad_unref_then_use(void)
{
    obj_t *o = obj_new("session");
    if (o == NULL) return;
    obj_unref(o); /* the only reference is gone */
    (void)o->refs; /* @expect cwe=416 kind=use-after-free interprocedural=true */
}

void bad_kref_put_then_use(void)
{
    kobj_t *o = (kobj_t *)calloc(1, sizeof(*o));
    if (o == NULL) return;
    o->ref.refcount = 1;
    o->name = strdup("device");
    (void)kref_put(&o->ref, kobj_release); /* the release callback freed it */
    (void)o->ref.refcount; /* @expect cwe=416 kind=use-after-free interprocedural=true */
}

void bad_py_decref_then_use(void)
{
    pyobject_t *o = (pyobject_t *)calloc(1, sizeof(*o));
    if (o == NULL) return;
    o->ob_refcnt = 1;
    o->ob_type_name = strdup("Module");
    Py_DECREF(o); /* the dealloc function freed it */
    (void)o->ob_refcnt; /* @expect cwe=416 kind=use-after-free interprocedural=true */
}

/* An extra reference is held between the two releases, so the use is live. */
int good_acquire_release_use_release(void)
{
    obj_t *o = obj_new("session");
    if (o == NULL) return -1;
    obj_ref(o);
    obj_unref(o);
    int r = o->refs; /* @nofinding */
    obj_unref(o);
    return r;
}

/* The parameter is a borrowed reference; this function never releases it. */
size_t good_borrowed_reference_use(obj_t *borrowed)
{
    return strlen(borrowed->name); /* @nofinding */
}

int main(void)
{
    bad_unref_then_use();
    bad_kref_put_then_use();
    bad_py_decref_then_use();
    (void)good_acquire_release_use_release();
    obj_t *shared = obj_new("shared");
    if (shared != NULL) {
        (void)good_borrowed_reference_use(shared);
        obj_unref(shared);
    }
    return 0;
}
