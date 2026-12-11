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

#include <arena_allocator.h>
#include <common.h>

#ifdef KEVUE_VALGRIND
#include <valgrind/memcheck.h>
#include <valgrind/valgrind.h>
#define VG_NOACCESS(a, b)          VALGRIND_MAKE_MEM_NOACCESS((a), (b))
#define VG_UNDEFINED(a, b)         VALGRIND_MAKE_MEM_UNDEFINED((a), (b))
#define VG_DEFINED(a, b)           VALGRIND_MAKE_MEM_DEFINED((a), (b))
#define VG_CREATE_MEMPOOL(a, b, c) VALGRIND_CREATE_MEMPOOL((a), (b), (c))
#define VG_MEMPOOL_ALLOC(a, b, c)  VALGRIND_MEMPOOL_ALLOC((a), (b), (c))
#define VG_MEMPOOL_TRIM(a, b, c)   VALGRIND_MEMPOOL_TRIM((a), (b), (c))
#define VG_DESTROY_MEMPOOL(a)      VALGRIND_DESTROY_MEMPOOL((a))
#else
#define VG_NOACCESS(a, b)          ((void)0)
#define VG_UNDEFINED(a, b)         ((void)0)
#define VG_DEFINED(a, b)           ((void)0)
#define VG_CREATE_MEMPOOL(a, b, c) ((void)0)
#define VG_MEMPOOL_ALLOC(a, b, c)  ((void)0)
#define VG_MEMPOOL_TRIM(a, b, c)   ((void)0)
#define VG_DESTROY_MEMPOOL(a)      ((void)0)
#endif

#define KEVUE_ARENA_HEADER_SIZE (u64)sizeof(Arena)

static u32 get_page_size();
static void *memory_reserve(size_t size);
static bool memory_commit(void *ptr, size_t size);
static bool memory_decommit(void *ptr, size_t size);
static bool memory_free(void *ptr, size_t size);
static void *kevue_malloc(size_t size, size_t align, void *ctx);
static void *kevue_calloc(size_t n, size_t size, size_t align, void *ctx);
static void *kevue_realloc(void *ptr, size_t size, size_t old_size, size_t align, void *ctx);
static void *kevue_alloc_aligned(size_t size, size_t align, void *ctx);
static void kevue_free(void *ptr, void *ctx);

struct Arena {
    u64 res_size;
    u64 cmt_chunk_size;

    u64 pos;
    u64 cmt_pos;
#ifdef TRACE
    u64 push_count, bytes_pushed, bytes_popped, pad_bytes, zeroed_bytes;
    u64 peak_pos, peak_cmt, commit_calls, decommit_calls;
    u64 failed_commit_calls, failed_decommit_calls, clear_count;
#endif
};

static u32 get_page_size()
{
    return (u32)sysconf(_SC_PAGE_SIZE);
}

static void *memory_reserve(size_t size)
{
    void *out = mmap(NULL, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return out == MAP_FAILED ? NULL : out;
}

static bool memory_commit(void *ptr, size_t size)
{
    return mprotect(ptr, size, PROT_READ | PROT_WRITE) == 0;
}

static bool memory_decommit(void *ptr, size_t size)
{
    if (madvise(ptr, size, MADV_DONTNEED) != 0) return false;
    return mprotect(ptr, size, PROT_NONE) == 0;
}

static bool memory_free(void *ptr, size_t size)
{
    return munmap(ptr, size) == 0;
}

Arena *kevue_arena_create(u64 reserve_size, u64 commit_size)
{
    if (commit_size > reserve_size) return NULL;
    u32 page_size = get_page_size();

    reserve_size = align_up_pow2(reserve_size, page_size);
    commit_size = align_up_pow2(commit_size, page_size);

    Arena *arena = memory_reserve(reserve_size);
    if (arena == NULL) return NULL;
    bool res = memory_commit(arena, commit_size);
#ifdef TRACE
    arena->commit_calls += 1;
#endif
    if (!res) {
#ifdef TRACE
        arena->failed_commit_calls += 1;
#endif
        return NULL;
    }
    arena->res_size = reserve_size;
    arena->cmt_chunk_size = commit_size;
    arena->pos = KEVUE_ARENA_HEADER_SIZE;
    arena->cmt_pos = commit_size;
#ifdef TRACE
    arena->peak_cmt = arena->cmt_pos;
    arena->peak_pos = arena->pos;
#endif
    VG_CREATE_MEMPOOL(arena, 0, 0);
    VG_NOACCESS((u8 *)arena + arena->pos, arena->cmt_pos - arena->pos);
    return arena;
}

void kevue_arena_destroy(Arena *arena)
{
#ifdef TRACE
    print_trace(generate_timestamp());
    print_expr_val("%p", (void *)arena);
    print_expr_val("%zu", arena->res_size);
    print_expr_val("%zu", arena->cmt_chunk_size);
    print_expr_val("%zu", arena->pos);
    print_expr_val("%zu", arena->cmt_pos);
    print_expr_val("%zu", arena->push_count);
    print_expr_val("%zu", arena->bytes_pushed);
    print_expr_val("%zu", arena->bytes_popped);
    print_expr_val("%zu", arena->zeroed_bytes);
    print_expr_val("%zu", arena->pad_bytes);
    print_expr_val("%zu", arena->peak_pos);
    print_expr_val("%zu", arena->peak_cmt);
    print_expr_val("%zu", arena->commit_calls);
    print_expr_val("%zu", arena->decommit_calls);
    print_expr_val("%zu", arena->clear_count);
    print_expr_val("%zu", arena->failed_commit_calls);
    print_expr_val("%zu", arena->failed_decommit_calls);
#endif
    VG_DESTROY_MEMPOOL(arena);
    memory_free(arena, arena->res_size);
}

void *kevue_arena_push(Arena *arena, u64 size, bool non_zero)
{
    return kevue_arena_push_aligned(arena, size, KEVUE_ARENA_ALIGN_DEFAULT, non_zero);
}

void *kevue_arena_push_aligned(Arena *arena, u64 size, u64 align, bool non_zero)
{
    if (arena == NULL) return NULL;
    // move pos so new item is aligned accordingly
    u64 prev_pos = align_up_pow2(arena->pos, align);
    u64 next_pos = prev_pos + size;
    if (next_pos > arena->res_size) {
        return NULL;
    }
#ifdef TRACE
    arena->pad_bytes += prev_pos - arena->pos;
#endif
    u64 size_to_zero = 0;
    if (!non_zero && prev_pos < arena->cmt_pos) {
        // zero memory in between prev_pos and next_pos, consider future zero paging by OS
        size_to_zero = min(arena->cmt_pos, next_pos) - prev_pos;
    }
    if (arena->cmt_pos < next_pos) {
        // align commit position up to page chunk boundary
        u64 new_cmt_pos = next_pos;
        u64 new_cmt_pos_aligned = new_cmt_pos + arena->cmt_chunk_size - 1;
        new_cmt_pos_aligned -= new_cmt_pos_aligned % arena->cmt_chunk_size;
        u64  new_cmt_pos_clamped = min(new_cmt_pos_aligned, arena->res_size);
        u8  *new_ptr = (u8 *)arena + arena->cmt_pos;
        u64  cmt_size = new_cmt_pos_clamped - arena->cmt_pos;
        bool res = memory_commit(new_ptr, cmt_size);
#ifdef TRACE
        arena->commit_calls += 1;
#endif
        if (!res) {
#ifdef TRACE
            arena->failed_commit_calls += 1;
#endif
            return NULL;
        }
        VG_NOACCESS((u8 *)arena + arena->cmt_pos, cmt_size);
        arena->cmt_pos = new_cmt_pos_clamped;
#ifdef TRACE
        arena->peak_cmt = max(arena->cmt_pos, arena->peak_cmt);
#endif
    }
    void *out = NULL;
    if (arena->cmt_pos >= next_pos) {
        out = (u8 *)arena + prev_pos;
        VG_NOACCESS((u8 *)arena + arena->pos, prev_pos - arena->pos); // padding
        VG_MEMPOOL_ALLOC(arena, out, size);
        arena->pos = next_pos;
        VG_DEFINED(out, size); // NOTE: memset occurs in another place
        if (size_to_zero > 0) {
            memset(out, 0, size_to_zero);
        }
#ifdef TRACE
        arena->bytes_pushed += size;
        arena->zeroed_bytes += size_to_zero;
        arena->push_count += 1;
        arena->peak_pos = max(arena->pos, arena->peak_pos);
#endif
    }
    return out;
}

void kevue_arena_pop(Arena *arena, u64 size)
{
    size = min(size, arena->pos - KEVUE_ARENA_HEADER_SIZE);
    arena->pos -= size;
#ifdef TRACE
    arena->bytes_popped += size;
#endif
    VG_MEMPOOL_TRIM(arena, arena, arena->pos);
}

void kevue_arena_pop_to(Arena *arena, u64 pos)
{
    u64 size = pos < arena->pos ? arena->pos - pos : 0;
    kevue_arena_pop(arena, size);
}

void kevue_arena_clear(Arena *arena)
{
#ifdef TRACE
    arena->clear_count += 1;
#endif
    kevue_arena_pop_to(arena, KEVUE_ARENA_HEADER_SIZE);
}

Arena *kevue_arena_clone(Arena *src)
{
    if (src == NULL) return NULL;
    Arena *dst = kevue_arena_create(src->res_size, src->cmt_chunk_size);
    if (dst == NULL) return NULL;
    u64 hdr = KEVUE_ARENA_HEADER_SIZE;
    if (src->pos == hdr) {
        return dst;
    }
    if (!kevue_arena_push_aligned(dst, src->pos - hdr, kevue_alignof(u8), false)) {
        kevue_arena_destroy(dst);
        return NULL;
    }
    memcpy((u8 *)dst + hdr, (u8 *)src + hdr, src->pos - hdr);
    return dst;
}

bool kevue_arena_copy(Arena *dst, Arena *src)
{
    if (src == NULL || dst == NULL) return false;
    u64 hdr = KEVUE_ARENA_HEADER_SIZE;
    if (src->pos == hdr) {
        return false;
    }
    u64 dst_cmt_pos = dst->cmt_pos;
    u64 dst_pos = dst->cmt_pos;
    kevue_arena_clear(dst);
    if (!kevue_arena_push_aligned(dst, src->pos - hdr, kevue_alignof(u8), false)) {
        dst->cmt_pos = dst_cmt_pos;
        dst->pos = dst_pos;
        return false;
    }
    memcpy((u8 *)dst + hdr, (u8 *)src + hdr, src->pos - hdr);
    return true;
}

void kevue_arena_shrink(Arena *arena)
{
    if (arena == NULL) return;
    if (arena->pos < KEVUE_ARENA_HEADER_SIZE) return;
    u64 new_cmt_pos = arena->pos;
    u64 new_cmt_pos_aligned = new_cmt_pos + arena->cmt_chunk_size - 1;
    new_cmt_pos_aligned -= new_cmt_pos_aligned % arena->cmt_chunk_size;
    u64 new_cmt_pos_clamped = min(new_cmt_pos_aligned, arena->res_size);
    if (new_cmt_pos_clamped >= arena->cmt_pos) return;
    u64  cmt_size = arena->cmt_pos - new_cmt_pos_clamped;
    u8  *new_ptr = (u8 *)arena + new_cmt_pos_clamped;
    bool res = memory_decommit(new_ptr, cmt_size);
#ifdef TRACE
    arena->decommit_calls += 1;
#endif
    if (!res) {
#ifdef TRACE
        arena->failed_decommit_calls += 1;
#endif
        return;
    }
    arena->cmt_pos = new_cmt_pos_clamped;
    VG_MEMPOOL_TRIM(arena, arena, arena->pos);
}

TempArena kevue_arena_temp_begin(Arena *arena)
{
    return (TempArena) { .arena = arena, .pos = arena->pos };
}

void kevue_arena_temp_end(TempArena temp)
{
    kevue_arena_pop_to(temp.arena, temp.pos);
}

static thread_local Arena *_kevue_scratch_arenas[2] = { NULL, NULL };

TempArena kevue_arena_scratch_get(Arena **conflicts, u32 conflicts_count)
{
    if (_kevue_scratch_arenas[0] == NULL) {
        for (i32 i = 0; i < (i32)ARRAY_LEN(_kevue_scratch_arenas); i++) {
            Arena *arena = kevue_arena_create(
                KEVUE_ARENA_SCRATCH_RESERVE_SIZE_DEFAULT,
                KEVUE_ARENA_SCRATCH_COMMIT_SIZE_DEFAULT);
            if (arena == NULL) return (TempArena) { 0 };
            _kevue_scratch_arenas[i] = arena;
        }
    }
    i32 scratch_index = -1;

    for (i32 i = 0; i < (i32)ARRAY_LEN(_kevue_scratch_arenas); i++) {
        bool conflict_found = false;

        for (u32 j = 0; j < conflicts_count; j++) {
            if (_kevue_scratch_arenas[i] == conflicts[j]) {
                conflict_found = true;
                break;
            }
        }

        if (!conflict_found) {
            scratch_index = i;
            break;
        }
    }

    if (scratch_index == -1) {
        return (TempArena) { 0 };
    }
    return kevue_arena_temp_begin(_kevue_scratch_arenas[scratch_index]);
}

void kevue_arena_scratch_release(TempArena scratch)
{
    kevue_arena_temp_end(scratch);
}

static void *kevue_malloc(size_t size, size_t align, void *ctx)
{
    if (ctx == NULL) return NULL;
    return kevue_arena_push_aligned((Arena *)ctx, size, align, true);
}

static void *kevue_calloc(size_t n, size_t size, size_t align, void *ctx)
{
    if (ctx == NULL) return NULL;
    return kevue_arena_push_aligned((Arena *)ctx, n * size, align, false);
}

static void *kevue_realloc(void *ptr, size_t size, size_t old_size, size_t align, void *ctx)
{
    if (ctx == NULL) return NULL;
    if (ptr == NULL && size > 0) return kevue_arena_push_aligned((Arena *)ctx, size, align, true);
    if (ptr == NULL || size == 0 || old_size == 0) return NULL;
    if (size <= old_size) return ptr;
    Arena *arena = ctx;
    if ((u8 *)ptr + old_size == (u8 *)arena + arena->pos) {
        if (kevue_arena_push_aligned(arena, size - old_size, kevue_alignof(u8), true)) return ptr;
        return NULL;
    }
    u8 *new_ptr = kevue_arena_push_aligned(arena, size, align, true);
    if (new_ptr != NULL) {
        memcpy(new_ptr, ptr, old_size);
    }
    return new_ptr;
}

static void *kevue_alloc_aligned(size_t size, size_t align, void *ctx)
{
    if (ctx == NULL) return NULL;
    return kevue_arena_push_aligned((Arena *)ctx, size, align, true);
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
        .ctx = kevue_arena_create(reserve_size, commit_size)
    };
}

KevueAllocator kevue_allocator_from_arena_ctx(void *ctx)
{
    Arena *arena = (Arena *)ctx;
    return kevue_allocator_from_arena_sizes(arena->res_size, arena->cmt_chunk_size);
}
