// MIT License
//
// Copyright (c) 2026 shadowy-pycoder
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
#ifndef SP_UTILS_H_
#define SP_UTILS_H_
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef SP_UTILS_DEF
#define SP_UTILS_DEF
#endif // SP_UTILS_DEF

typedef int8_t   sp_i8;
typedef int16_t  sp_i16;
typedef int32_t  sp_i32;
typedef int64_t  sp_i64;
typedef uint8_t  sp_u8;
typedef uint16_t sp_u16;
typedef uint32_t sp_u32;
typedef uint64_t sp_u64;
typedef float    sp_f32;
typedef double   sp_f64;
typedef uint8_t  sp_b8;
typedef uint16_t sp_b16;
typedef uint32_t sp_b32;
typedef uint64_t sp_b64;

#define SP_BUFFER_INIT_CAP 128
_Static_assert(SP_BUFFER_INIT_CAP > 0, "SP_BUFFER_INIT_CAP should be greater than 0");

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 202311L
#define SP_TYPEOF(x) typeof(x)
#elif defined(__GNUC__) || defined(__clang__)
#define SP_TYPEOF(x) __typeof__(x)
#endif // SP_TYPEOF

#if defined(__GNUC__) || defined(__clang__)
#define SP_THREAD_LOCAL __thread
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define SP_THREAD_LOCAL _Thread_local
#else
#error "no thread-local storage support"
#endif

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define SP_ALIGNOF(T) _Alignof(T)
#elif defined(__GNUC__) || defined(__clang__)
// https://github.com/llvm/llvm-project/issues/120357#issuecomment-2786280529
#define SP_ALIGNOF(T) __extension__ offsetof(struct {char _; T x; }, x)
#else
#define SP_ALIGNOF(T) offsetof(struct {char _; T x; }, x)
#endif // SP_ALIGNOF

#if defined(__GNUC__) || defined(__clang__)
#define SP_EXPR_ALIGNOF(e) __alignof__(e)
#else
#define SP_EXPR_ALIGNOF(e) _Alignof(max_align_t)
#endif

#if defined(__GNUC__) || defined(__clang__)
// https://gcc.gnu.org/onlinedocs/gcc-4.7.2/gcc/Function-Attributes.html
#define SP_PRINTF_FORMAT(STRING_INDEX, FIRST_TO_CHECK) __attribute__((format(printf, STRING_INDEX, FIRST_TO_CHECK)))
#else
#define SP_PRINTF_FORMAT(STRING_INDEX, FIRST_TO_CHECK)
#endif // SP_PRINTF_FORMAT

#if defined(__linux__)
#define SP_OS "Linux"
#elif defined(_WIN32) || defined(_WIN64)
#define SP_OS "Windows"
#elif defined(__APPLE__) && defined(__MACH__)
#define SP_OS "macOS"
#elif defined(__FreeBSD__)
#define SP_OS "FreeBSD"
#elif defined(__NetBSD__)
#define SP_OS "NetBSD"
#elif defined(__OpenBSD__)
#define SP_OS "OpenBSD"
#elif defined(__DragonFly__)
#define SP_OS "DragonFly BSD"
#elif defined(__unix__)
#define SP_OS "Unix"
#else
#define SP_OS "Unknown OS"
#endif // SP_OS

#if defined(__x86_64__) || defined(_M_X64)
#define SP_ARCH "x86_64"
#elif defined(__i386__) || defined(_M_IX86)
#define SP_ARCH "x86"
#elif defined(__aarch64__) || defined(_M_ARM64)
#define SP_ARCH "arm64"
#elif defined(__arm__) || defined(_M_ARM)
#define SP_ARCH "arm"
#elif defined(__riscv) && (__riscv_xlen == 64)
#define SP_ARCH "riscv64"
#elif defined(__riscv) && (__riscv_xlen == 32)
#define SP_ARCH "riscv32"
#elif defined(__ppc64__) || defined(__powerpc64__)
#define SP_ARCH "ppc64"
#elif defined(__ppc__) || defined(__powerpc__)
#define SP_ARCH "ppc"
#elif defined(__s390x__)
#define SP_ARCH "s390x"
#else
#define SP_ARCH "Unknown arch"
#endif // SP_ARCH

#ifdef SP_TYPEOF
#define sp_max(a, b) __extension__({ \
    SP_TYPEOF(a)                     \
    _a = (a);                        \
    SP_TYPEOF(b)                     \
    _b = (b);                        \
    _a > _b ? _a : _b;               \
})
#define sp_min(a, b) __extension__({ \
    SP_TYPEOF(a)                     \
    _a = (a);                        \
    SP_TYPEOF(b)                     \
    _b = (b);                        \
    _a < _b ? _a : _b;               \
})
#else
#define sp_max(a, b) ((a) > (b) ? (a) : (b))
#define sp_min(a, b) ((a) < (b) ? (a) : (b))
#endif // SP_TYPEOF

#define sp_is_pow2(x)          ((x) && (((x) & ((x) - 1)) == 0))
#define sp_is_pow2_or_0(x)     ((((x) & ((x) - 1)) == 0))
#define sp_align_up_pow2(x, a) ((x) + (((a) - ((x) & ((a) - 1))) & ((a) - 1)))

#define sp_print_err(...) sp__print_err(__VA_ARGS__, "")
#define sp__print_err(fmt, ...) \
    fprintf(stderr, "[%s] ERROR: %s: " fmt "%s\n", sp_generate_timestamp(), __func__, __VA_ARGS__)

#define sp_print_info(...) sp__print_info(__VA_ARGS__, "")
#define sp__print_info(fmt, ...) \
    fprintf(stdout, "[%s] INFO: " fmt "%s\n", sp_generate_timestamp(), __VA_ARGS__)

#ifdef SP_DEBUG
#define sp_print_debug(...) sp__print_debug(__VA_ARGS__, "")
#define sp__print_debug(fmt, ...) \
    fprintf(stdout, "[%s] DEBUG: %s:%d:%s: " fmt "%s\n", sp_generate_timestamp(), __FILE__, __LINE__, __func__, __VA_ARGS__)
#else
#define sp_print_debug(...) ((void)0)
#endif

#ifdef SP_TRACE
#define sp_print_trace(...) sp__print_trace(__VA_ARGS__, "")
#define sp__print_trace(fmt, ...) \
    fprintf(stdout, "[%s] TRACE: %s:%d:%s: " fmt "%s\n", sp_generate_timestamp(), __FILE__, __LINE__, __func__, __VA_ARGS__)
#else
#define sp_print_trace(...) ((void)0)
#endif

#define sp_print_expr_val(fmt, expr) fprintf(stdout, #expr " = " fmt "\n", (expr))

#define SP_UNREACHABLE(where)                                                                 \
    do {                                                                                      \
        fprintf(stderr, "%s:%d:%s UNREACHABLE: %s\n", __FILE__, __LINE__, __func__, (where)); \
        exit(EXIT_FAILURE);                                                                   \
    } while (0)

#define SP_TODO(what)                                                                 \
    do {                                                                              \
        fprintf(stderr, "%s:%d:%s TODO: %s\n", __FILE__, __LINE__, __func__, (what)); \
        exit(EXIT_FAILURE);                                                           \
    } while (0)

#define SP_UNUSED(v) ((void)v)

#define SP_ARRAY_LEN(array) (sizeof((array)) / sizeof((array)[0]))

#define SP_KiB(n) ((sp_u64)(n) << 10)
#define SP_MiB(n) ((sp_u64)(n) << 20)
#define SP_GiB(n) ((sp_u64)(n) << 30)
#define SP_TiB(n) ((sp_u64)(n) << 40)

/**
 * @brief Initialize a dynamic array.
 */
#define sp_dyna_init(_ctx, dyna, _capacity)                                                                     \
    do {                                                                                                        \
        if ((dyna) != NULL) {                                                                                   \
            memset((dyna), 0, sizeof(*(dyna)));                                                                 \
            (dyna)->ptr = SP_MALLOC((_ctx), (_capacity) * sizeof(*(dyna)->ptr), SP_EXPR_ALIGNOF(*(dyna)->ptr)); \
            assert((dyna)->ptr != NULL);                                                                        \
            (dyna)->capacity = (_capacity);                                                                     \
        }                                                                                                       \
    } while (0)

#define sp_dyna_reserve(_ctx, dyna, _reserve_capacity)                                             \
    do {                                                                                           \
        if ((dyna)->capacity == 0) (dyna)->capacity = SP_BUFFER_INIT_CAP;                          \
        sp_u64 initial_capacity = (dyna)->capacity;                                                \
        while ((dyna)->capacity < _reserve_capacity) (dyna)->capacity *= 2;                        \
        if ((dyna)->ptr == NULL || (dyna)->capacity > initial_capacity) {                          \
            (dyna)->ptr = SP_REALLOC((_ctx), (dyna)->ptr, (dyna)->capacity * sizeof(*(dyna)->ptr), \
                initial_capacity * sizeof(*(dyna)->ptr), SP_EXPR_ALIGNOF(*(dyna)->ptr));           \
            assert((dyna)->ptr != NULL);                                                           \
        }                                                                                          \
    } while (0)

/**
 * @brief Deinitialize a dynamic array.
 *
 * @pre Dynamic array must be initialized.
 */
#define sp_dyna_deinit(_ctx, dyna)                   \
    do {                                             \
        if ((dyna) != NULL && (dyna)->ptr != NULL) { \
            SP_FREE((_ctx), (dyna)->ptr);            \
            (dyna)->ptr = NULL;                      \
        }                                            \
    } while (0)

/**
 * @brief Append new @p item to dynamic array.
 *
 * @pre Dynamic array must be initialized.
 *
 * Credits to https://github.com/tsoding/nob.h
 */
#define sp_dyna_append(_ctx, dyna, _item)                  \
    do {                                                   \
        if ((dyna) != NULL) {                              \
            sp_dyna_reserve(_ctx, dyna, (dyna)->size + 1); \
            (dyna)->ptr[(dyna)->size++] = (_item);         \
        }                                                  \
    } while (0)

/**
 * @brief Append new items to dynamic array.
 *
 * @pre Dynamic array must be initialized.
 *
 * Credits to https://github.com/tsoding/nob.h
 */
#define sp_dyna_extend(_ctx, dyna, _items, _items_count)                                         \
    do {                                                                                         \
        if ((dyna) != NULL) {                                                                    \
            sp_dyna_reserve(_ctx, dyna, (dyna)->size + (_items_count));                          \
            memcpy((dyna)->ptr + (dyna)->size, (_items), (_items_count) * sizeof(*(dyna)->ptr)); \
            (dyna)->size += (_items_count);                                                      \
        }                                                                                        \
    } while (0)

/**
 * @brief Remove item with @p index from dynamic array.
 *
 * @pre Dynamic array must be initialized.
 * @note Caller must ensure @p index is less than array length.
 * @note The order of items is not preserved after deletion.
 */
#define sp_dyna_remove(dyna, _index)                                    \
    do {                                                                \
        if ((dyna) != NULL && (dyna)->ptr != NULL) {                    \
            sp_u64 index_to_remove = (_index);                          \
            assert(index_to_remove < (dyna)->size);                     \
            (dyna)->ptr[index_to_remove] = (dyna)->ptr[--(dyna)->size]; \
        }                                                               \
    } while (0)

/**
 * @brief Remove and return last item from dynamic array.
 *
 * @pre Dynamic array must be initialized.
 * @note Caller must ensure array length is greater than 0.
 */

#define sp_dyna_pop(dyna) (dyna)->ptr[assert((dyna)->size > 0), --(dyna)->size]

#ifdef SP_TYPEOF
#define sp_dyna_foreach(dyna, it) for (SP_TYPEOF((dyna)->ptr) it = (dyna)->ptr; it < (dyna)->ptr + (dyna)->size; it++)
#else
#define sp_dyna_foreach(dyna, T, it) for (T *it = (dyna)->ptr; it < (dyna)->ptr + (dyna)->size; it++)
#endif // SP_TYPEOF

#ifdef SP_TYPEOF
#define sp_dyna_foreach_from_offset(dyna, it, offset) for (SP_TYPEOF((dyna)->ptr) it = (dyna)->ptr + (offset); it < (dyna)->ptr + (dyna)->size; it++)
#else
#define sp_dyna_foreach_from_offset(dyna, T, it, offset) for (T *it = (dyna)->ptr + (offset); it < (dyna)->ptr + (dyna)->size; it++)
#endif // SP_TYPEOF

/**
 * @brief Increase dynamic array capacity up to @p n items.
 *
 * @pre Dynamic array must be initialized.
 */
#define sp_dyna_grow(_ctx, dyna, n)                                                          \
    do {                                                                                     \
        if ((dyna) != NULL) {                                                                \
            if ((dyna)->ptr == NULL || (dyna)->capacity < (n)) {                             \
                (dyna)->ptr = SP_REALLOC(_ctx, (dyna)->ptr, (n) * sizeof(*(dyna)->ptr),      \
                    (dyna)->capacity * sizeof(*(dyna)->ptr), SP_EXPR_ALIGNOF(*(dyna)->ptr)); \
                assert((dyna)->ptr != NULL);                                                 \
                (dyna)->capacity = (n);                                                      \
            }                                                                                \
        }                                                                                    \
    } while (0)

/**
 * @brief Increase dynamic array capacity by @p n items.
 *
 * @pre Dynamic array must be initialized.
 */
#define sp_dyna_expand(_ctx, dyna, n)                                                            \
    do {                                                                                         \
        if ((dyna) != NULL) {                                                                    \
            sp_u64 initial_capacity = (dyna)->capacity;                                          \
            (dyna)->capacity += n;                                                               \
            (dyna)->ptr = SP_REALLOC(_ctx, (dyna)->ptr, (dyna)->capacity * sizeof(*(dyna)->ptr), \
                initial_capacity * sizeof(*(dyna)->ptr), SP_EXPR_ALIGNOF(*(dyna)->ptr));         \
            assert((dyna)->ptr != NULL);                                                         \
        }                                                                                        \
    } while (0)

/**
 * @brief Returns the current monotonic time in nanoseconds.
 *
 * @return Current time in nanoseconds.
 *
 * @note Uses a monotonic clock source not subject to wall-clock changes.
 * @note On Linux, this is backed by clock_gettime(CLOCK_MONOTONIC_RAW).
 * @note Suitable for interval measurement and benchmarking.
 */
SP_UTILS_DEF sp_u64 sp_nsec_now(void);

/**
 * @brief Generates a formatted timestamp string.
 *
 * @note Format is "YYYY-MM-DD HH:MM:SS.nnnnnnnnnZ"
 */
SP_UTILS_DEF const sp_u8 *sp_generate_timestamp(void);

/**
 * @brief Generates a random 64-bit value.
 *
 * @param x  Receives the random value.
 *
 * @return true on success, false on failure.
 *
 * @note Uses a system entropy source.
 * @note On Linux, failures originate from getrandom(2) and
 *       set errno accordingly.
 */
SP_UTILS_DEF bool sp_random_u64(sp_u64 *x);

/**
 * Round up @p x to the nearest power of 2.
 */
SP_UTILS_DEF sp_u64 sp_round_up_pow2(sp_u64 x);

/**
 * @brief Check if provided port string is within (0, 65535] range.
 */
SP_UTILS_DEF bool sp_is_valid_port(const char *port);

/**
 * @brief Check if provided addr string is valid IPv4/IPv6.
 */
SP_UTILS_DEF bool sp_is_valid_ip(const char *addr);

#ifdef SP_VALGRIND
#include <valgrind/memcheck.h>
#include <valgrind/valgrind.h>
#define SP_VG_NOACCESS(a, b)          VALGRIND_MAKE_MEM_NOACCESS((a), (b))
#define SP_VG_UNDEFINED(a, b)         VALGRIND_MAKE_MEM_UNDEFINED((a), (b))
#define SP_VG_DEFINED(a, b)           VALGRIND_MAKE_MEM_DEFINED((a), (b))
#define SP_VG_CREATE_MEMPOOL(a, b, c) VALGRIND_CREATE_MEMPOOL((a), (b), (c))
#define SP_VG_MEMPOOL_ALLOC(a, b, c)  VALGRIND_MEMPOOL_ALLOC((a), (b), (c))
#define SP_VG_MEMPOOL_TRIM(a, b, c)   VALGRIND_MEMPOOL_TRIM((a), (b), (c))
#define SP_VG_DESTROY_MEMPOOL(a)      VALGRIND_DESTROY_MEMPOOL((a))
#else
#define SP_VG_NOACCESS(a, b)          ((void)0)
#define SP_VG_UNDEFINED(a, b)         ((void)0)
#define SP_VG_DEFINED(a, b)           ((void)0)
#define SP_VG_CREATE_MEMPOOL(a, b, c) ((void)0)
#define SP_VG_MEMPOOL_ALLOC(a, b, c)  ((void)0)
#define SP_VG_MEMPOOL_TRIM(a, b, c)   ((void)0)
#define SP_VG_DESTROY_MEMPOOL(a)      ((void)0)
#endif // SP_VALGRIND

#endif // SP_UTILS_H_

// #define SP_UTILS_IMPLEMENTATION
#ifdef SP_UTILS_IMPLEMENTATION
#ifndef SP_UTILS_IMPLEMENTATION_GUARD_
#define SP_UTILS_IMPLEMENTATION_GUARD_
#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/random.h>
#include <sys/time.h>
#include <time.h>

#if (defined(SP_MALLOC) + defined(SP_REALLOC) + defined(SP_FREE)) == 0
#define SP_MALLOC(ctx, size, align)                     ((void)(ctx), (void)(align), malloc((size)))
#define SP_REALLOC(ctx, ptr, new_size, old_size, align) ((void)(ctx), (void)(old_size), (void)align, realloc((ptr), (new_size)))
#define SP_FREE(ctx, ptr)                               ((void)(ctx), free((ptr)))
#elif (defined(SP_MALLOC) + defined(SP_REALLOC) + defined(SP_FREE)) < 3
#error "define all of SP_MALLOC, SP_REALLOC, SP_FREE, or none"
#endif // SP_ALLOC

SP_UTILS_DEF sp_u64 sp_nsec_now(void)
{
#ifdef CLOCK_MONOTONIC_RAW
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (sp_u64)ts.tv_sec * 1000000000ull + (sp_u64)ts.tv_nsec;
#else
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (sp_u64)tv.tv_sec * 1000000000ull + (sp_u64)tv.tv_usec * 1000ull;
#endif
}

SP_UTILS_DEF const sp_u8 *sp_generate_timestamp(void)
{
    static SP_THREAD_LOCAL sp_u8 buf[32];
    struct tm                    tm;
    time_t                       sec;
    long                         nsec = 0;

#ifdef CLOCK_REALTIME
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    sec = ts.tv_sec;
    nsec = ts.tv_nsec;
    gmtime_r(&sec, &tm);
#else
    sec = time(NULL);
    tm = *gmtime(&sec);
#endif
    sp_u64 n = strftime((char *)buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
    snprintf((char *)buf + n, sizeof(buf) - n, ".%09ldZ", nsec);
    return buf;
}

SP_UTILS_DEF bool sp_random_u64(sp_u64 *x)
{
    sp_i64 n;
    do {
        n = getrandom(x, sizeof(*x), 0);
    } while (n < 0 && errno == EINTR);

    if (n != sizeof(*x)) return false;

    return true;
}

SP_UTILS_DEF sp_u64 sp_round_up_pow2(sp_u64 x)
{
    if (x <= 1)
        return 1;
    x--;
    x |= x >> 1;
    x |= x >> 2;
    x |= x >> 4;
    x |= x >> 8;
    x |= x >> 16;
#if SIZE_MAX > UINT32_MAX
    x |= x >> 32;
#endif
    return x + 1;
}

SP_UTILS_DEF bool sp_is_valid_port(const char *port)
{
    char         *end;
    unsigned long val;
    errno = 0;
    val = strtoul(port, &end, 10);
    if (errno) return false;
    if (end == port || *end != '\0') return false;
    if (val == 0 || val > 65535) return false;
    return true;
}

SP_UTILS_DEF bool sp_is_valid_ip(const char *addr)
{
    return inet_pton(AF_INET, (const char *)addr, &(struct in_addr) { 0 }) == 1 || inet_pton(AF_INET6, (const char *)addr, &(struct in6_addr) { 0 }) == 1;
}

#endif // SP_UTILS_IMPLEMENTATION_GUARD_
#endif // SP_UTILS_IMPLEMENTATION

#ifndef SP_UTILS_STRIP_PREFIX_GUARD_
#define SP_UTILS_STRIP_PREFIX_GUARD_
#ifndef SP_UTILS_NOSTRIP_PREFIX
#define i8                       sp_i8
#define i16                      sp_i16
#define i32                      sp_i32
#define i64                      sp_i64
#define u8                       sp_u8
#define u16                      sp_u16
#define u32                      sp_u32
#define u64                      sp_u64
#define f32                      sp_f32
#define f64                      sp_f64
#define b8                       sp_b8
#define b16                      sp_b16
#define b32                      sp_b32
#define b64                      sp_b64
#define max                      sp_max
#define min                      sp_min
#define is_pow2                  sp_is_pow2
#define is_pow2_or_0             sp_is_pow2_or_0
#define align_up_pow2            sp_align_up_pow2
#define print_err                sp_print_err
#define print_info               sp_print_info
#define print_debug              sp_print_debug
#define print_trace              sp_print_trace
#define print_expr_val           sp_print_expr_val
#define UNREACHABLE              SP_UNREACHABLE
#define TODO                     SP_TODO
#define UNUSED                   SP_UNUSED
#define ARRAY_LEN                SP_ARRAY_LEN
#define KiB                      SP_KiB
#define MiB                      SP_MiB
#define GiB                      SP_GiB
#define TiB                      SP_TiB
#define nsec_now                 sp_nsec_now
#define generate_timestamp       sp_generate_timestamp
#define random_u64               sp_random_u64
#define round_up_pow2            sp_round_up_pow2
#define is_valid_port            sp_is_valid_port
#define is_valid_ip              sp_is_valid_ip
#define dyna_init                sp_dyna_init
#define dyna_deinit              sp_dyna_deinit
#define dyna_append              sp_dyna_append
#define dyna_extend              sp_dyna_extend
#define dyna_remove              sp_dyna_remove
#define dyna_pop                 sp_dyna_pop
#define dyna_foreach             sp_dyna_foreach
#define dyna_foreach_from_offset sp_dyna_foreach_from_offset
#define dyna_grow                sp_dyna_grow
#define dyna_expand              sp_dyna_expand
#endif // SP_UTILS_NOSTRIP_PREFIX
#endif // SP_UTILS_STRIP_PREFIX_GUARD_
