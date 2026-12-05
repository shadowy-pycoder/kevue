/*
 * Copyright 2025-2026 shadowy-pycoder
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
/**
 * @file common.h
 * @brief Helper functions and macro.
 */
#pragma once

#include <allocator.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

#include <kevue_types.h>

#if (defined(USE_TCMALLOC) + defined(USE_JEMALLOC) + defined(USE_MIMALLOC) + defined(USE_ARENA)) > 1
#error "You can define only one memory allocator at a time"
#endif
#if defined(USE_TCMALLOC)
#include <tcmalloc_allocator.h>
#elif defined(USE_JEMALLOC)
#include <jemalloc_allocator.h>
#elif defined(USE_MIMALLOC)
#include <mimalloc_allocator.h>
#elif defined(USE_ARENA)
#include <arena_allocator.h>
#endif

#define KEVUE_HOST           "0.0.0.0"
#define KEVUE_PORT           "12111"
#define KEVUE_UNIX_SOCK_PATH "/tmp/kevue.sock"
#define BUF_SIZE             (32 * 1024)
#define READ_TIMEOUT         10
#define WRITE_TIMEOUT        10

#if !defined(VERSION)
#define VERSION "0.0.1"
#endif

#if defined(__linux__)
#define OS "Linux"
#elif defined(_WIN32) || defined(_WIN64)
#define OS "Windows"
#elif defined(__APPLE__) && defined(__MACH__)
#define OS "macOS"
#elif defined(__FreeBSD__)
#define OS "FreeBSD"
#elif defined(__NetBSD__)
#define OS "NetBSD"
#elif defined(__OpenBSD__)
#define OS "OpenBSD"
#elif defined(__DragonFly__)
#define OS "DragonFly BSD"
#elif defined(__unix__)
#define OS "Unix"
#else
#define OS "Unknown OS"
#endif

#if defined(__x86_64__) || defined(_M_X64)
#define ARCH "x86_64"
#elif defined(__i386__) || defined(_M_IX86)
#define ARCH "x86"
#elif defined(__aarch64__) || defined(_M_ARM64)
#define ARCH "arm64"
#elif defined(__arm__) || defined(_M_ARM)
#define ARCH "arm"
#elif defined(__riscv) && (__riscv_xlen == 64)
#define ARCH "riscv64"
#elif defined(__riscv) && (__riscv_xlen == 32)
#define ARCH "riscv32"
#elif defined(__ppc64__) || defined(__powerpc64__)
#define ARCH "ppc64"
#elif defined(__ppc__) || defined(__powerpc__)
#define ARCH "ppc"
#elif defined(__s390x__)
#define ARCH "s390x"
#else
#define ARCH "Unknown arch"
#endif

// stolen from https://github.com/tsoding/nob.h
#define UNREACHABLE(where)                                                                  \
    do {                                                                                    \
        fprintf(stderr, "%s:%d:%s UNREACHABLE: %s\n", __FILE__, __LINE__, __func__, where); \
        exit(EXIT_FAILURE);                                                                 \
    } while (0)

#define TODO(what)                                                                  \
    do {                                                                            \
        fprintf(stderr, "%s:%d:%s TODO: %s\n", __FILE__, __LINE__, __func__, what); \
        exit(EXIT_FAILURE);                                                         \
    } while (0)

#define UNUSED(v) ((void)v)

#define ARRAY_LEN(array) (sizeof(array) / sizeof(array[0]))

#define print_err(ts, fmt, ...) \
    fprintf(stderr, "[%s] ERROR: %s: " fmt "\n", ts, __func__, ##__VA_ARGS__)

#ifdef DEBUG
#define print_debug(ts, fmt, ...) \
    fprintf(stdout, "[%s] DEBUG: %s:%d:%s: " fmt "\n", ts, __FILE__, __LINE__, __func__, ##__VA_ARGS__)
#else
#define print_debug(ts, fmt, ...) ((void)0)
#endif

#define print_info(ts, fmt, ...) fprintf(stdout, "[%s] INFO: " fmt "\n", ts, ##__VA_ARGS__)

#ifdef TRACE
#define print_trace(ts) \
    fprintf(stdout, "[%s] TRACE: %s:%d:%s\n", ts, __FILE__, __LINE__, __func__)
#else
#define print_trace(ts) ((void)0)
#endif

#ifdef TRACE
#define print_expr_val(fmt, expr) fprintf(stdout, #expr " = " fmt "\n", (expr))
#else
#define print_expr_val(ts, fmt, ...) ((void)0)
#endif

#if defined(__GNUC__) || defined(__clang__)
#define max(a, b) ({        \
    __typeof__(a) _a = (a); \
    __typeof__(b) _b = (b); \
    _a > _b ? _a : _b;      \
})
#define min(a, b) ({        \
    __typeof__(a) _a = (a); \
    __typeof__(b) _b = (b); \
    _a < _b ? _a : _b;      \
})
#else
#define max(a, b) ((a) > (b) ? (a) : (b))
#define min(a, b) ((a) < (b) ? (a) : (b))
#endif

#define is_pow2(x)      ((x) && (((x) & ((x) - 1)) == 0))
#define is_pow2_or_0(x) ((((x) & ((x) - 1)) == 0))

#if defined(__GNUC__) || defined(__clang__)
// https://gcc.gnu.org/onlinedocs/gcc-4.7.2/gcc/Function-Attributes.html
#define KEVUE_PRINTF_FORMAT(STRING_INDEX, FIRST_TO_CHECK) __attribute__((format(printf, STRING_INDEX, FIRST_TO_CHECK)))
#else
#define KEVUE_PRINTF_FORMAT(STRING_INDEX, FIRST_TO_CHECK)
#endif

#if (defined(__GNUC__) || defined(__clang__)) && defined(USE_ARENA)
#define KEVUE_ATTR_ALIGN(a) __attribute__((aligned((a))))
#else
#define KEVUE_ATTR_ALIGN(a)
#endif

#define align_up_pow2(x, a) ((x) + ((a) - ((x) & ((a) - 1)) & ((a) - 1)))

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define kevue_alignof(T) _Alignof(T)
#else
#define kevue_alignof(T) offsetof(struct {char _; T x; }, x)
#endif

#if defined(__GNUC__) || defined(__clang__)
#define kevue_expr_alignof(e) __alignof__(e)
#else
#define kevue_expr_alignof(e) _Alignof(max_align_t)
#endif

static inline KevueAllocator *kevue_allocator(void)
{
#if defined(USE_TCMALLOC)
    return &kevue_tcmalloc_allocator;
#elif defined(USE_JEMALLOC)
    return &kevue_jemalloc_allocator;
#elif defined(USE_MIMALLOC)
    return &kevue_mimalloc_allocator;
#elif defined(USE_ARENA)
    return NULL;
#else
    return &kevue_default_allocator;
#endif
}

/**
 * Wrapper for @c inet_ntop with dispatching for IPv4 and IPv6 addresses.
 */
const u8 *inet_ntop2(void *addr, u8 *buf, u64 size);

/**
 * Wrapper for @c ntohs with dispatching for IPv4 and IPv6 addresses and ports.
 */
u16 ntohs2(void *addr);

/**
 * Round up @p x to the nearest power of 2.
 */
u64 round_up_pow2(u64 x);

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
bool random_u64(u64 *x);

/**
 * @brief Returns the current monotonic time in nanoseconds.
 *
 * @return Current time in nanoseconds.
 *
 * @note Uses a monotonic clock source not subject to wall-clock changes.
 * @note On Linux, this is backed by clock_gettime(CLOCK_MONOTONIC_RAW).
 * @note Suitable for interval measurement and benchmarking.
 */
u64 nsec_now(void);

/**
 * @brief Generates a formatted timestamp string.
 *
 * @note Format is "YYYY-MM-DD HH:MM:SS.nnnnnnnnnZ"
 */
const u8 *generate_timestamp(void);

/**
 * @brief Check if provided port string is within (0, 65535] range.
 */
bool is_valid_port(u8 *port);

/**
 * @brief Check if provided addr string is valid IPv4/IPv6.
 */
bool is_valid_ip(const u8 *addr);
