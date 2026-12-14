#include <stddef.h>
#include <unistd.h>

int pqc_forbid_heap;

void *__real_malloc(size_t n);
void *__real_calloc(size_t nmemb, size_t size);
void *__real_realloc(void *ptr, size_t n);

static void die_heap(void)
{
    static const char msg[] = "handshake called the heap\n";
    ssize_t n = write(2, msg, sizeof(msg) - 1u);

    if (n < 0) {
        _exit(99);
    }
    _exit(99);
}

void *__wrap_malloc(size_t n)
{
    if (pqc_forbid_heap) {
        die_heap();
    }
    return __real_malloc(n);
}

void *__wrap_calloc(size_t nmemb, size_t size)
{
    if (pqc_forbid_heap) {
        die_heap();
    }
    return __real_calloc(nmemb, size);
}

void *__wrap_realloc(void *ptr, size_t n)
{
    if (pqc_forbid_heap) {
        die_heap();
    }
    return __real_realloc(ptr, n);
}
