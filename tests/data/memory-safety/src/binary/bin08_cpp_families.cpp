// Allocation families in C++ binaries. operator new[] and operator delete
// are distinct imports with mangled names (_Znam, _ZdlPv and their MSVC
// equivalents), so a mismatch is visible at the call sites without types.
#include <cstdlib>
#include <cstring>
#include <memory>

struct Item {
    int id;
    char name[28];
};

__attribute__((noinline)) int touch(const Item *items, int n)
{
    int s = 0;
    for (int i = 0; i < n; i++)
        s += items[i].id;
    return s;
}

int bad_array_new_scalar_delete(int n)
{
    if (n <= 0 || n > 1024)
        return 0;
    Item *items = new Item[n];
    std::memset(items, 0, sizeof(Item) * n);
    int s = touch(items, n);
    delete items; // @expect cwe=762 kind=mismatched-dealloc sink=operator-delete
    return s;
}

int good_array_new_array_delete(int n)
{
    if (n <= 0 || n > 1024)
        return 0;
    Item *items = new Item[n];
    std::memset(items, 0, sizeof(Item) * n);
    int s = touch(items, n);
    delete[] items; // @nofinding
    return s;
}

int bad_malloc_delete(void)
{
    Item *item = static_cast<Item *>(std::malloc(sizeof(Item)));
    if (item == nullptr)
        return 0;
    std::memset(item, 0, sizeof(Item));
    int s = touch(item, 1);
    delete item; // @expect cwe=762 kind=mismatched-dealloc sink=operator-delete
    return s;
}

int bad_new_free(void)
{
    Item *item = new Item();
    int s = touch(item, 1);
    std::free(item); // @expect cwe=762 kind=mismatched-dealloc sink=free
    return s;
}

int good_unique_ptr_array(int n)
{
    if (n <= 0 || n > 1024)
        return 0;
    std::unique_ptr<Item[]> items(new Item[n]());
    return touch(items.get(), n); // @nofinding
}

int bad_use_after_delete(void)
{
    Item *item = new Item();
    item->id = 7;
    delete item;
    return touch(item, 1); // @expect cwe=416 kind=use-after-free sink=call-arg
}
