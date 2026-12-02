/* CWE-415: Double free through the GCC cleanup attribute.
 *
 * Every spelling is defined the way its project defines it, reduced to what
 * this file uses: Linux's DEFINE_FREE()/__free() pair from
 * include/linux/cleanup.h and include/linux/slab.h, glib's autocleanup macros
 * from glib/gmacros.h and glib/glib-autocleanups.h, and systemd's
 * _cleanup_free_ from src/basic/alloc-util.h with TAKE_PTR from
 * src/fundamental/macro-fundamental.h. The cleanup function runs once per
 * scope exit, so an explicit free of the same pointer is a double free.
 */
#include <ctype.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ---- Linux: include/linux/cleanup.h, include/linux/compiler_attributes.h ---- */
#define __always_inline inline __attribute__((__always_inline__))

#define DEFINE_FREE(_name, _type, _free) \
	static __always_inline void __free_##_name(void *p) { _type _T = *(_type *)p; _free; }

#define __free(_name)	__attribute__((__cleanup__(__free_##_name)))

/* The kernel spells the first two locals with C23 auto; typeof(&(p)) is the
 * same inference on the compilers that predate it. */
#define __get_and_null(p, nullvalue)           \
	({                                     \
		typeof(&(p)) __ptr = &(p);     \
		typeof(*__ptr) __val = *__ptr; \
		*__ptr = nullvalue;            \
		__val;                         \
	})

/* The kernel version wraps this in a must-check helper so a discarded result
 * warns; the value semantics are the ones here. */
#define no_free_ptr(p) \
	((typeof(p)) __get_and_null(p, NULL))

#define return_ptr(p)	return no_free_ptr(p)

/* include/linux/slab.h */
typedef unsigned int gfp_t;
#define GFP_KERNEL 0xcc0

void *kmalloc(size_t size, gfp_t flags) __attribute__((malloc))
	__attribute__((alloc_size(1)));
void kfree(const void *objp);

DEFINE_FREE(kfree, void *, if (_T) kfree(_T))

/* ---- glib: glib/gmacros.h, glib/glib-autocleanups.h, glib/gmem.h ---- */
#define _GLIB_CLEANUP(func) __attribute__((cleanup(func)))

typedef void *gpointer;
typedef struct _GHashTable GHashTable;
void g_free(void *mem);
char *g_strdup(const char *str);

static __attribute__((unused)) inline void
g_autoptr_cleanup_generic_gfree (void *p)
{
  void **pp = (void**)p;
  g_free (*pp);
}

#define g_autofree _GLIB_CLEANUP(g_autoptr_cleanup_generic_gfree)

#define _GLIB_AUTOPTR_FUNC_NAME(TypeName) glib_autoptr_cleanup_##TypeName
#define _GLIB_AUTOPTR_TYPENAME(TypeName)  TypeName##_autoptr

#define _GLIB_DEFINE_AUTOPTR_CLEANUP_FUNCS(TypeName, cleanup)              \
  typedef TypeName *_GLIB_AUTOPTR_TYPENAME(TypeName);                      \
  static __attribute__((unused)) inline void                               \
  _GLIB_AUTOPTR_FUNC_NAME(TypeName) (TypeName **_ptr)                      \
    { if (*_ptr) (cleanup) ((TypeName *) *_ptr); }

#define G_DEFINE_AUTOPTR_CLEANUP_FUNC(TypeName, func) \
  _GLIB_DEFINE_AUTOPTR_CLEANUP_FUNCS(TypeName, func)

#define g_autoptr(TypeName) \
  _GLIB_CLEANUP(_GLIB_AUTOPTR_FUNC_NAME(TypeName)) _GLIB_AUTOPTR_TYPENAME(TypeName)

GHashTable *g_hash_table_new(int (*hash)(const void *key),
		int (*equal)(const void *a, const void *b));
void g_hash_table_insert(GHashTable *table, gpointer key, gpointer value);
unsigned int g_hash_table_size(GHashTable *table);
void g_hash_table_unref(GHashTable *table);

G_DEFINE_AUTOPTR_CLEANUP_FUNC(GHashTable, g_hash_table_unref)

static inline gpointer
g_steal_pointer (gpointer pp)
{
  gpointer *ptr = (gpointer *) pp;
  gpointer ref;

  ref = *ptr;
  *ptr = NULL;

  return ref;
}

#define g_steal_pointer(pp) ((typeof (*pp)) (g_steal_pointer) (pp))

/* ---- systemd: src/basic/alloc-util.h, src/fundamental/macro-fundamental.h ---- */
#define _cleanup_(x) __attribute__((__cleanup__(x)))

#define mfree(memory)                           \
        ({                                      \
                free(memory);                   \
                (typeof(memory)) NULL;          \
        })

static inline void freep(void *p) {
        *(void**)p = mfree(*(void**) p);
}

#define _cleanup_free_ _cleanup_(freep)

#define TAKE_GENERIC(var, type, nullvalue)       \
        ({                                       \
                type *_pvar_ = &(var);           \
                type _var_ = *_pvar_;            \
                type _nullvalue_ = nullvalue;    \
                *_pvar_ = _nullvalue_;           \
                _var_;                           \
        })
#define TAKE_PTR_TYPE(ptr, type) TAKE_GENERIC(ptr, type, NULL)
#define TAKE_PTR(ptr) TAKE_PTR_TYPE(ptr, typeof(ptr))

/* ---- scope cleanup, Linux __free(kfree) ---- */

/* A defect needs the variable to be dead twice: once by the explicit free,
 * once by the compiler-generated cleanup call at the scope exit. The marker
 * sits on the line whose exit runs the cleanup. */
int bad_kernel_free_then_scope_exit(size_t len)
{
    char *buf __free(kfree) = kmalloc(len, GFP_KERNEL);
    if (buf == NULL) return -1;
    memset(buf, 0, len);
    kfree(buf); /* freed here, the cleanup call frees it again below */
    return 0; /* @expect cwe=415 kind=double-free scope-exit=true */
}

char *bad_kernel_return_without_steal(const char *input)
{
    size_t len = strlen(input);
    char *buf __free(kfree) = kmalloc(len + 1, GFP_KERNEL);
    if (buf == NULL) return NULL;
    memcpy(buf, input, len + 1);
    return buf; /* @expect cwe=416 kind=use-after-free interprocedural=true scope-exit=true */
}

size_t bad_kernel_uses_returned_buffer(const char *input)
{
    char *text = bad_kernel_return_without_steal(input);
    size_t n = strlen(text); /* the cleanup call freed this in the callee */
    return n;
}

/* ---- scope cleanup, glib g_autofree / g_autoptr ---- */

char *bad_glib_return_without_steal(const char *input)
{
    g_autofree char *text = g_strdup(input);
    if (text == NULL) return NULL;
    text[0] = (char)toupper((unsigned char)text[0]);
    return text; /* @expect cwe=416 kind=use-after-free interprocedural=true scope-exit=true */
}

size_t bad_glib_uses_returned_text(const char *input)
{
    char *text = bad_glib_return_without_steal(input);
    size_t n = strlen(text); /* the cleanup call freed this in the callee */
    return n;
}

int bad_glib_unref_then_scope_exit(size_t n_keys)
{
    g_autoptr(GHashTable) table = g_hash_table_new(NULL, NULL);
    if (table == NULL) return -1;
    for (size_t i = 0; i < n_keys; i++)
        g_hash_table_insert(table, (gpointer)(uintptr_t)i, (gpointer)(uintptr_t)i);
    g_hash_table_unref(table); /* released here, the cleanup releases it again below */
    return (int)n_keys; /* @expect cwe=415 kind=double-free scope-exit=true */
}

/* ---- scope cleanup, systemd _cleanup_free_ ---- */

typedef struct service_unit {
    char *fragment_path;
    int state;
} service_unit_t;

static service_unit_t loaded_unit; /* owned elsewhere and outlives the function below */

void bad_systemd_store_into_outliving_struct(const char *path)
{
    _cleanup_free_ char *fragment = strdup(path);
    if (fragment == NULL) return;
    loaded_unit.fragment_path = fragment; /* stored, the cleanup call frees it at the scope exit */
    /* @expect cwe=416 kind=use-after-free interprocedural=true scope-exit=true */
}

int bad_systemd_reads_stored_path(void)
{
    const char *path = loaded_unit.fragment_path; /* freed by the cleanup call above */
    if (path == NULL) return -1;
    return path[0];
}

int good_systemd_plain_use(const char *input)
{
    _cleanup_free_ char *cmd = strdup(input);
    if (cmd == NULL) return -1;
    return cmd[0]; /* @nofinding */
}

/* The cleanup call sees a null pointer and frees nothing. */
void good_glib_free_then_null(const char *input)
{
    g_autofree char *scratch = g_strdup(input);
    if (scratch == NULL) return;
    g_free(scratch);
    scratch = NULL; /* @nofinding */
}

int good_systemd_free_then_null(const char *input)
{
    _cleanup_free_ char *cmd = strdup(input);
    if (cmd == NULL) return -1;
    free(cmd);
    cmd = NULL; /* @nofinding */
    return 0;
}

/* Ownership moves out on every exit path, including the early one. */
char *good_kernel_return_ptr(size_t len)
{
    char *buf __free(kfree) = kmalloc(len + 1, GFP_KERNEL);
    if (buf == NULL) return NULL;
    buf[0] = 'k';
    return_ptr(buf); /* @nofinding */
}

char *good_kernel_no_free_ptr(size_t len)
{
    char *buf __free(kfree) = kmalloc(len + 1, GFP_KERNEL);
    if (buf == NULL) return NULL;
    buf[0] = 'n';
    return no_free_ptr(buf); /* @nofinding */
}

char *good_glib_steal_on_return(const char *input)
{
    g_autofree char *text = g_strdup(input);
    if (text == NULL) return NULL;
    text[0] = (char)toupper((unsigned char)text[0]);
    return g_steal_pointer(&text); /* @nofinding */
}

char *good_systemd_take_ptr(const char *input)
{
    _cleanup_free_ char *path = strdup(input);
    if (path == NULL) return NULL;
    return TAKE_PTR(path); /* @nofinding */
}

size_t good_glib_autoptr_use(size_t n_keys)
{
    g_autoptr(GHashTable) table = g_hash_table_new(NULL, NULL);
    if (table == NULL) return 0;
    for (size_t i = 0; i < n_keys; i++)
        g_hash_table_insert(table, (gpointer)(uintptr_t)i, (gpointer)(uintptr_t)i);
    return g_hash_table_size(table); /* @nofinding */
}

/* The cleanup call runs on the early return and frees the buffer exactly once. */
int good_kernel_cleanup_on_early_return(size_t len)
{
    char *buf __free(kfree) = kmalloc(len, GFP_KERNEL);
    if (buf == NULL) return -1;
    if (len < 2 || len > (1u << 20)) return -1; /* @nofinding */
    memcpy(buf, "ok", 2);
    return buf[0]; /* @nofinding */
}

/* A goto out of a nested block leaves the variable's scope, so the cleanup
 * call runs there too. */
int good_kernel_goto_out_of_nested(size_t n, const char *src)
{
    int rc = -1;

    if (n > 0) {
        char *buf __free(kfree) = kmalloc(n + 1, GFP_KERNEL);
        if (buf == NULL) goto out; /* @nofinding */
        memcpy(buf, src, n);
        buf[n] = 0;
        if (buf[0] == 0) {
            if (n > 8) goto out; /* @nofinding */
        }
        rc = (int)n;
    }
out:
    return rc; /* @nofinding */
}

/* A break leaves the loop body block, so the cleanup call runs there. */
size_t good_glib_break_out_of_loop(const char **lines, size_t count)
{
    size_t copied = 0;

    for (size_t i = 0; i < count; i++) {
        g_autofree char *line = g_strdup(lines[i]);
        if (line == NULL) break; /* @nofinding */
        if (line[0] == '#') break; /* @nofinding */
        copied++;
    }
    return copied; /* @nofinding */
}

int main(void)
{
    static const char *lines[] = { "one", "#comment", "three" };

    (void)bad_kernel_free_then_scope_exit(16);
    (void)bad_kernel_uses_returned_buffer("payload");
    (void)bad_glib_uses_returned_text("payload");
    (void)bad_glib_unref_then_scope_exit(3);
    bad_systemd_store_into_outliving_struct("proc.service");
    (void)bad_systemd_reads_stored_path();
    (void)good_systemd_plain_use("cat /proc/self/status");
    good_glib_free_then_null("scratch");
    (void)good_systemd_free_then_null("systemctl restart foo");
    (void)good_kernel_return_ptr(8);
    (void)good_kernel_no_free_ptr(8);
    (void)good_glib_steal_on_return("text");
    (void)good_systemd_take_ptr("/etc/hosts");
    (void)good_glib_autoptr_use(3);
    (void)good_kernel_cleanup_on_early_return(16);
    (void)good_kernel_goto_out_of_nested(7, "payload");
    (void)good_glib_break_out_of_loop(lines, 3);
    return 0;
}
