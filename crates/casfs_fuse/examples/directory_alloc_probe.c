/* Optional glibc instrumentation for directory_profile.py. Never linked into
 * CASFS. Count successful interposed requests in the designated daemon. This
 * is not live heap size, and direct mmap or internal libc allocations bypass
 * these entry points. */
#define _GNU_SOURCE
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

extern void *__libc_malloc(size_t);
extern void *__libc_calloc(size_t, size_t);
extern void *__libc_realloc(void *, size_t);

struct counters {
    _Atomic uint64_t pid;
    _Atomic uint64_t malloc_calls, malloc_bytes;
    _Atomic uint64_t calloc_calls, calloc_bytes;
    _Atomic uint64_t realloc_calls, realloc_bytes;
};
_Static_assert(sizeof(struct counters) == 7 * 8, "counter layout mismatch");
_Static_assert(ATOMIC_LLONG_LOCK_FREE == 2, "lock-free counters required");

static struct counters *counts;
static pid_t owner;

__attribute__((constructor)) static void start(void) {
    const char *value = getenv("CASFS_PROFILE_ALLOC_FD");
    if (!value || !*value) return;
    char *end = NULL;
    long parsed = strtol(value, &end, 10);
    if (*end || parsed < 3 || parsed > INT32_MAX) return;
    int fd = (int)parsed;
    struct stat info;
    if (fstat(fd, &info) || !S_ISREG(info.st_mode)
        || info.st_size != sizeof(struct counters)) return;
    void *page = mmap(NULL, sizeof(struct counters), PROT_READ | PROT_WRITE,
                      MAP_SHARED, fd, 0);
    close(fd);
    unsetenv("CASFS_PROFILE_ALLOC_FD");
    if (page == MAP_FAILED) return;
    owner = getpid();
    counts = page;
    atomic_store(&counts->pid, (uint64_t)owner);
}

static int observing(void) {
    return counts && getpid() == owner;
}

void *malloc(size_t size) {
    void *result = __libc_malloc(size);
    if (result && observing()) {
        atomic_fetch_add_explicit(&counts->malloc_calls, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&counts->malloc_bytes, size, memory_order_relaxed);
    }
    return result;
}

void *calloc(size_t count, size_t width) {
    void *result = __libc_calloc(count, width);
    if (result && observing()) {
        atomic_fetch_add_explicit(&counts->calloc_calls, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&counts->calloc_bytes, count * width, memory_order_relaxed);
    }
    return result;
}

void *realloc(void *ptr, size_t size) {
    void *result = __libc_realloc(ptr, size);
    if (result && observing()) {
        atomic_fetch_add_explicit(&counts->realloc_calls, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&counts->realloc_bytes, size, memory_order_relaxed);
    }
    return result;
}
