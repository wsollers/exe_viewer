/* Functions whose calls look wrong without debug information. See ../README.md. */
#include <stdarg.h>

#ifdef _WIN32
#define NOINLINE __declspec(noinline)
#define STDCALL __stdcall
int _fltused;
#else
#define NOINLINE __attribute__((noinline))
#define STDCALL
#endif

typedef double real;
typedef unsigned long long wide;
typedef int (*compare)(int, int);
enum color { red, green, blue };
struct node {
    int key;
    char name[12];
    struct node *next;
};

volatile int sink;

NOINLINE struct node *list_find(struct node *head, int key) {
    while (head && head->key != key)
        head = head->next;
    return head;
}

NOINLINE int log_line(int level, const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    sink += level + *format + va_arg(arguments, int);
    va_end(arguments);
    return sink;
}

NOINLINE real scale(real value, float by, enum color shade) {
    return value * (double)by + (int)shade + sink;
}

NOINLINE int apply(compare function, int left, wide right) {
    return function(left, (int)right) + sink;
}

NOINLINE int STDCALL difference(int left, int right) { return left - right + sink; }

/* Only called with the same second argument, so optimizers remove that parameter. */
static NOINLINE int specialized(int first, int second, int third) {
    return first * second - third + sink;
}

NOINLINE int compare_keys(int left, int right) { return left - right; }

NOINLINE int driver(struct node *head, int count) {
    struct node *found = list_find(head, count);
    if (!found)
        return -1;
    log_line(2, "%d %d", found->next->key, count);
    found->key = (int)scale(count * 2.0, 1.5f, blue);
    return apply(compare_keys, count, 9) + difference(count, 3) + specialized(count, 5, sink);
}

int entry(void) {
    struct node only = {0};
    only.next = &only;
    return driver(&only, sink);
}
