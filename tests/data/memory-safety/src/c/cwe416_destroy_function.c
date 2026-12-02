/* CWE-416: Use of an object after a destroy function released it.
 *
 * A destroy function frees the members of its argument and then the argument
 * itself, with or without a NULL guard, with a loop over a list of members,
 * or by calling another destroy function. Anything the caller still holds is
 * dangling after the call. A function that frees only when a flag is set is
 * not a destroy function: a use after it is not a defect. */
#include <stdlib.h>
#include <string.h>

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

/* Frees members, then the argument. No NULL guard. */
void obj_destroy_no_guard(obj_t *o)
{
    free(o->name);
    free(o);
}

/* The same destroy with a NULL guard on the parameter. */
void obj_destroy_null_guard(obj_t *o)
{
    if (o == NULL) return;
    free(o->name);
    free(o);
}

typedef struct attr_node {
    struct attr_node *next;
    char *value;
} attr_node_t;

typedef struct attr_list {
    attr_node_t *head;
    size_t count;
} attr_list_t;

/* Loops over a linked list of members, then frees the argument. */
void attr_list_destroy(attr_list_t *list)
{
    attr_node_t *node = list->head;
    while (node != NULL) {
        attr_node_t *next = node->next;
        free(node->value);
        free(node);
        node = next;
    }
    list->head = NULL;
    free(list);
}

typedef struct config_table {
    obj_t *owner;
    attr_list_t *attrs;
    char *path;
} config_table_t;

/* Members destroyed by their own destroy functions, then the argument. */
void config_table_destroy(config_table_t *t)
{
    obj_destroy_null_guard(t->owner);
    attr_list_destroy(t->attrs);
    free(t->path);
    free(t);
}

void bad_use_after_no_guard_destroy(void)
{
    obj_t *o = obj_new("session");
    if (o == NULL) return;
    obj_destroy_no_guard(o);
    (void)o->refs; /* @expect cwe=416 kind=use-after-free interprocedural=true */
}

void bad_use_after_guarded_destroy(void)
{
    obj_t *o = obj_new("session");
    if (o == NULL) return;
    obj_destroy_null_guard(o);
    (void)o->refs; /* @expect cwe=416 kind=use-after-free interprocedural=true */
}

void bad_use_after_list_destroy(void)
{
    attr_list_t *list = (attr_list_t *)calloc(1, sizeof(*list));
    if (list == NULL) return;
    attr_node_t *node = (attr_node_t *)calloc(1, sizeof(*node));
    if (node == NULL) {
        free(list);
        return;
    }
    node->value = strdup("utf8");
    list->head = node;
    list->count = 1;
    attr_list_destroy(list);
    (void)list->count; /* @expect cwe=416 kind=use-after-free interprocedural=true */
}

void bad_use_after_table_destroy(void)
{
    config_table_t *t = (config_table_t *)calloc(1, sizeof(*t));
    if (t == NULL) return;
    t->owner = obj_new("table");
    t->path = strdup("/etc/app.conf");
    config_table_destroy(t);
    (void)t->path; /* @expect cwe=416 kind=use-after-free interprocedural=true */
}

/* Destroy, then hand the name to a fresh object. */
void good_destroy_then_reassign(void)
{
    obj_t *o = obj_new("old");
    if (o == NULL) return;
    obj_destroy_null_guard(o);
    o = obj_new("new");
    if (o == NULL) return;
    (void)o->refs; /* @nofinding */
    obj_destroy_null_guard(o);
}

/* Frees only when the flag says the object is ours, so a use after the call
 * is not a defect. */
void obj_free_if_owned(obj_t *o, int owned)
{
    if (owned) {
        free(o->name);
        free(o);
    }
}

int good_use_after_flag_gated_free(void)
{
    obj_t *o = obj_new("borrowed");
    if (o == NULL) return -1;
    obj_free_if_owned(o, 0); /* the flag says the object is not ours to free */
    return o->refs; /* @nofinding */
}

int main(void)
{
    bad_use_after_no_guard_destroy();
    bad_use_after_guarded_destroy();
    bad_use_after_list_destroy();
    bad_use_after_table_destroy();
    good_destroy_then_reassign();
    (void)good_use_after_flag_gated_free();
    return 0;
}
