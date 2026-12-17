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
 * @file arena_allocator.c
 * @brief arena allocator implementation.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <threads.h>
#include <unistd.h>

static void *kevue_malloc(size_t size, size_t align, void *ctx);
static void *kevue_calloc(size_t n, size_t size, size_t align, void *ctx);
static void *kevue_realloc(void *ptr, size_t size, size_t old_size, size_t align, void *ctx);
static void *kevue_alloc_aligned(size_t size, size_t align, void *ctx);
static void kevue_free(void *ptr, void *ctx);

#ifdef USE_ARENA
#define SP_ARENA_IMPLEMENTATION
#include <arena_allocator.h>

static void *kevue_malloc(size_t size, size_t align, void *ctx)
{
    if (ctx == NULL) return NULL;
    return arena_push_aligned((Arena *)ctx, size, align, true);
}

static void *kevue_calloc(size_t n, size_t size, size_t align, void *ctx)
{
    if (ctx == NULL) return NULL;
    return arena_push_aligned((Arena *)ctx, n * size, align, false);
}

static void *kevue_realloc(void *ptr, size_t size, size_t old_size, size_t align, void *ctx)
{
    if (ctx == NULL) return NULL;
    if (ptr == NULL && size > 0) return arena_push_aligned((Arena *)ctx, size, align, true);
    if (ptr == NULL || size == 0 || old_size == 0) return NULL;
    if (size <= old_size) return ptr;
    Arena *arena = ctx;
    if ((u8 *)ptr + old_size == (u8 *)arena + arena->pos) {
        if (arena_push_aligned(arena, size - old_size, SP_ALIGNOF(u8), true)) return ptr;
        return NULL;
    }
    u8 *new_ptr = arena_push_aligned(arena, size, align, true);
    if (new_ptr != NULL) {
        memcpy(new_ptr, ptr, old_size);
    }
    return new_ptr;
}

static void *kevue_alloc_aligned(size_t size, size_t align, void *ctx)
{
    if (ctx == NULL) return NULL;
    return arena_push_aligned((Arena *)ctx, size, align, true);
}

static void kevue_free(void *ptr, void *ctx)
{
    UNUSED(ctx);
    UNUSED(ptr);
}

KevueAllocator kevue_allocator_from_arena(Arena *arena)
{
    return (KevueAllocator) {
        .malloc = kevue_malloc,
        .calloc = kevue_calloc,
        .realloc = kevue_realloc,
        .alloc_aligned = kevue_alloc_aligned,
        .free = kevue_free,
        .ctx = arena,
    };
}

KevueAllocator kevue_allocator_from_arena_sizes(u64 reserve_size, u64 commit_size)
{
    return (KevueAllocator) {
        .malloc = kevue_malloc,
        .calloc = kevue_calloc,
        .realloc = kevue_realloc,
        .alloc_aligned = kevue_alloc_aligned,
        .free = kevue_free,
        .ctx = arena_create(reserve_size, commit_size)
    };
}

KevueAllocator kevue_allocator_from_arena_ctx(void *ctx)
{
    Arena *arena = (Arena *)ctx;
    return kevue_allocator_from_arena_sizes(arena->res_size, arena->cmt_chunk_size);
}
#endif
