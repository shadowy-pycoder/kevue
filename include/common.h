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
#if (defined(USE_TCMALLOC) + defined(USE_JEMALLOC) + defined(USE_MIMALLOC) + defined(USE_ARENA)) > 1
#error "You can define only one memory allocator at a time"
#endif
#if defined(USE_TCMALLOC)
#include <gperftools/tcmalloc.h>
#include <tcmalloc_allocator.h>
#define SP_MALLOC(ctx, size, align)                     ((void)(ctx), (void)(align), tc_malloc((size)))
#define SP_REALLOC(ctx, ptr, new_size, old_size, align) ((void)(ctx), (void)(old_size), (void)align, tc_realloc((ptr), (new_size)))
#define SP_FREE(ctx, ptr)                               ((void)(ctx), tc_free((ptr)))
#elif defined(USE_JEMALLOC)
#include <jemalloc/jemalloc.h>
#include <jemalloc_allocator.h>
#define SP_MALLOC(ctx, size, align)                     ((void)(ctx), (void)(align), malloc((size)))
#define SP_REALLOC(ctx, ptr, new_size, old_size, align) ((void)(ctx), (void)(old_size), (void)align, realloc((ptr), (new_size)))
#define SP_FREE(ctx, ptr)                               ((void)(ctx), free((ptr)))
#elif defined(USE_MIMALLOC)
#include <mimalloc.h>
#include <mimalloc_allocator.h>
#define SP_MALLOC(ctx, size, align)                     ((void)(ctx), (void)(align), mi_malloc((size)))
#define SP_REALLOC(ctx, ptr, new_size, old_size, align) ((void)(ctx), (void)(old_size), (void)align, mi_realloc((ptr), (new_size)))
#define SP_FREE(ctx, ptr)                               ((void)(ctx), mi_free((ptr)))
#elif defined(USE_ARENA)
#define SP_MALLOC(ctx, size, align)                     (arena_push_aligned((ctx), (size), (align), true))
#define SP_REALLOC(ctx, ptr, new_size, old_size, align) (arena_realloc((ctx), (ptr), (new_size), (old_size), (align)))
#define SP_FREE(ctx, ptr)                               ((void)(ctx), (void)(ptr))
#include <arena_allocator.h>
#endif

#include <sp_buffer.h>
#include <sp_utils.h>

#define KEVUE_HOST           "0.0.0.0"
#define KEVUE_PORT           "12111"
#define KEVUE_UNIX_SOCK_PATH "/tmp/kevue.sock"
#define BUF_SIZE             (32 * 1024)
#define READ_TIMEOUT         10
#define WRITE_TIMEOUT        10

#if !defined(VERSION)
#define VERSION "0.0.1"
#endif

#if (defined(__GNUC__) || defined(__clang__)) && defined(USE_ARENA)
#define KEVUE_ATTR_ALIGN(a) __attribute__((aligned((a))))
#else
#define KEVUE_ATTR_ALIGN(a)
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
