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
#ifndef SP_ARENA_H_
#define SP_ARENA_H_
#include <stdbool.h>
#include <stddef.h>

#ifndef SP_ARENA_DEF
#define SP_ARENA_DEF
#endif // SP_ARENA_DEF

// #define SP_UTILS_NOSTRIP_PREFIX
#include "sp_utils.h"

#ifndef SP_ARENA_ALIGN_DEFAULT
#define SP_ARENA_ALIGN_DEFAULT (sp_u64)sizeof(uintptr_t)
#endif
#ifndef SP_ARENA_RESERVE_SIZE_DEFAULT
#define SP_ARENA_RESERVE_SIZE_DEFAULT SP_GiB(4)
#endif
#ifndef SP_ARENA_COMMIT_SIZE_DEFAULT
#define SP_ARENA_COMMIT_SIZE_DEFAULT SP_MiB(32)
#endif
#ifndef SP_ARENA_SCRATCH_RESERVE_SIZE_DEFAULT
#define SP_ARENA_SCRATCH_RESERVE_SIZE_DEFAULT SP_MiB(64)
#endif
#ifndef SP_ARENA_SCRATCH_COMMIT_SIZE_DEFAULT
#define SP_ARENA_SCRATCH_COMMIT_SIZE_DEFAULT SP_MiB(1)
#endif

#define sp_arena_push_struct(arena, T)              (T *)sp_arena_push((arena), sizeof(T), false)
#define sp_arena_push_struct_nz(arena, T)           (T *)sp_arena_push((arena), sizeof(T), true)
#define sp_arena_push_struct_aligned(arena, T)      (T *)sp_arena_push_aligned((arena), sizeof(T), SP_ALIGNOF(T), false)
#define sp_arena_push_struct_aligned_nz(arena, T)   (T *)sp_arena_push_aligned((arena), sizeof(T), SP_ALIGNOF(T), true)
#define sp_arena_push_array(arena, T, n)            (T *)sp_arena_push((arena), sizeof(T) * (n), false)
#define sp_arena_push_array_nz(arena, T, n)         (T *)sp_arena_push((arena), sizeof(T) * (n), true)
#define sp_arena_push_array_aligned(arena, T, n)    (T *)sp_arena_push_aligned((arena), sizeof(T) * (n), SP_ALIGNOF(T), false)
#define sp_arena_push_array_aligned_nz(arena, T, n) (T *)sp_arena_push_aligned((arena), sizeof(T) * (n), SP_ALIGNOF(T), true)

typedef struct SP_Arena {
    sp_u64 res_size;
    sp_u64 cmt_chunk_size;

    sp_u64 pos;
    sp_u64 cmt_pos;
#ifdef SP_ARENA_TRACE
    sp_u64 push_count, bytes_pushed, bytes_popped, pad_bytes, zeroed_bytes;
    sp_u64 peak_pos, peak_cmt, commit_calls, decommit_calls;
    sp_u64 failed_commit_calls, failed_decommit_calls, clear_count;
    sp_u64 bytes_realloced;
#endif
} SP_Arena;

typedef struct SP_TempArena {
    SP_Arena *arena;
    sp_u64    pos;
} SP_TempArena;

SP_ARENA_DEF SP_Arena *sp_arena_create(sp_u64 reserve_size, sp_u64 commit_size);
SP_ARENA_DEF void sp_arena_destroy(SP_Arena *arena);
SP_ARENA_DEF void *sp_arena_push(SP_Arena *arena, sp_u64 size, bool non_zero);
SP_ARENA_DEF void *sp_arena_push_aligned(SP_Arena *arena, sp_u64 size, sp_u64 align, bool non_zero);
SP_ARENA_DEF void *sp_arena_realloc(SP_Arena *arena, void *ptr, size_t size, size_t old_size, size_t align);
SP_ARENA_DEF void sp_arena_pop(SP_Arena *arena, sp_u64 size);
SP_ARENA_DEF void sp_arena_pop_to(SP_Arena *arena, sp_u64 pos);
SP_ARENA_DEF void sp_arena_clear(SP_Arena *arena);
SP_ARENA_DEF void sp_arena_shrink(SP_Arena *arena);
SP_ARENA_DEF SP_Arena *sp_arena_clone(SP_Arena *src);
SP_ARENA_DEF bool sp_arena_copy(SP_Arena *dst, SP_Arena *src);
SP_ARENA_DEF SP_TempArena sp_arena_temp_begin(SP_Arena *arena);
SP_ARENA_DEF void sp_arena_temp_end(SP_TempArena temp);
SP_ARENA_DEF SP_TempArena sp_arena_scratch_get(SP_Arena **conflicts, sp_u32 conflicts_count);
SP_ARENA_DEF void sp_arena_scratch_release(SP_TempArena scratch);

#endif // SP_ARENA_H_

// #define SP_ARENA_IMPLEMENTATION
#ifdef SP_ARENA_IMPLEMENTATION
#ifndef SP_ARENA_IMPLEMENTATION_GUARD_
#define SP_ARENA_IMPLEMENTATION_GUARD_

#include <inttypes.h>
#include <sys/mman.h>
#include <unistd.h>

#define SP_ARENA_HEADER_SIZE (sp_u64)sizeof(SP_Arena)

SP_ARENA_DEF sp_u32 sp__get_page_size(void);
SP_ARENA_DEF void *sp__memory_reserve(size_t size);
SP_ARENA_DEF bool sp__memory_commit(void *ptr, size_t size);
SP_ARENA_DEF bool sp__memory_decommit(void *ptr, size_t size);
SP_ARENA_DEF bool sp__memory_free(void *ptr, size_t size);

SP_ARENA_DEF sp_u32 sp__get_page_size(void)
{
    return (sp_u32)sysconf(_SC_PAGE_SIZE);
}

SP_ARENA_DEF void *sp__memory_reserve(size_t size)
{
    void *out = mmap(NULL, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return out == MAP_FAILED ? NULL : out;
}

SP_ARENA_DEF bool sp__memory_commit(void *ptr, size_t size)
{
    return mprotect(ptr, size, PROT_READ | PROT_WRITE) == 0;
}

SP_ARENA_DEF bool sp__memory_decommit(void *ptr, size_t size)
{
#ifdef MADV_DONTNEED
    if (madvise(ptr, size, MADV_DONTNEED) != 0) return false;
#endif
    return mprotect(ptr, size, PROT_NONE) == 0;
}

SP_ARENA_DEF bool sp__memory_free(void *ptr, size_t size)
{
    return munmap(ptr, size) == 0;
}

SP_ARENA_DEF SP_Arena *sp_arena_create(sp_u64 reserve_size, sp_u64 commit_size)
{
    if (commit_size > reserve_size) return NULL;
    sp_u32 page_size = sp__get_page_size();

    reserve_size = sp_align_up_pow2(reserve_size, page_size);
    commit_size = sp_align_up_pow2(commit_size, page_size);

    SP_Arena *arena = sp__memory_reserve(reserve_size);
    if (arena == NULL) return NULL;
    bool res = sp__memory_commit(arena, commit_size);
#ifdef SP_ARENA_TRACE
    arena->commit_calls += 1;
#endif
    if (!res) {
#ifdef SP_ARENA_TRACE
        arena->failed_commit_calls += 1;
#endif
        return NULL;
    }
    arena->res_size = reserve_size;
    arena->cmt_chunk_size = commit_size;
    arena->pos = SP_ARENA_HEADER_SIZE;
    arena->cmt_pos = commit_size;
#ifdef SP_ARENA_TRACE
    arena->peak_cmt = arena->cmt_pos;
    arena->peak_pos = arena->pos;
#endif
    SP_VG_CREATE_MEMPOOL(arena, 0, 0);
    SP_VG_NOACCESS((sp_u8 *)arena + arena->pos, arena->cmt_pos - arena->pos);
    return arena;
}

SP_ARENA_DEF void sp_arena_destroy(SP_Arena *arena)
{
#ifdef SP_ARENA_TRACE
    sp_print_trace();
    sp_print_expr_val("%p", (void *)arena);
    sp_print_expr_val("%" PRIu64, arena->res_size);
    sp_print_expr_val("%" PRIu64, arena->cmt_chunk_size);
    sp_print_expr_val("%" PRIu64, arena->pos);
    sp_print_expr_val("%" PRIu64, arena->cmt_pos);
    sp_print_expr_val("%" PRIu64, arena->push_count);
    sp_print_expr_val("%" PRIu64, arena->bytes_pushed);
    sp_print_expr_val("%" PRIu64, arena->bytes_popped);
    sp_print_expr_val("%" PRIu64, arena->bytes_realloced);
    sp_print_expr_val("%" PRIu64, arena->zeroed_bytes);
    sp_print_expr_val("%" PRIu64, arena->pad_bytes);
    sp_print_expr_val("%" PRIu64, arena->peak_pos);
    sp_print_expr_val("%" PRIu64, arena->peak_cmt);
    sp_print_expr_val("%" PRIu64, arena->commit_calls);
    sp_print_expr_val("%" PRIu64, arena->decommit_calls);
    sp_print_expr_val("%" PRIu64, arena->clear_count);
    sp_print_expr_val("%" PRIu64, arena->failed_commit_calls);
    sp_print_expr_val("%" PRIu64, arena->failed_decommit_calls);
#endif
    SP_VG_DESTROY_MEMPOOL(arena);
    sp__memory_free(arena, arena->res_size);
}

SP_ARENA_DEF void *sp_arena_push(SP_Arena *arena, sp_u64 size, bool non_zero)
{
    return sp_arena_push_aligned(arena, size, SP_ARENA_ALIGN_DEFAULT, non_zero);
}

SP_ARENA_DEF void *sp_arena_push_aligned(SP_Arena *arena, sp_u64 size, sp_u64 align, bool non_zero)
{
    if (arena == NULL) return NULL;
    // move pos so new item is aligned accordingly
    sp_u64 prev_pos = sp_align_up_pow2(arena->pos, align);
    sp_u64 next_pos = prev_pos + size;
    if (next_pos > arena->res_size) {
        return NULL;
    }
#ifdef SP_ARENA_TRACE
    arena->pad_bytes += prev_pos - arena->pos;
#endif
    sp_u64 size_to_zero = 0;
    if (!non_zero && prev_pos < arena->cmt_pos) {
        // zero memory in between prev_pos and next_pos, consider future zero paging by OS
        size_to_zero = sp_min(arena->cmt_pos, next_pos) - prev_pos;
    }
    if (arena->cmt_pos < next_pos) {
        // align commit position up to page chunk boundary
        sp_u64 new_cmt_pos = next_pos;
        sp_u64 new_cmt_pos_aligned = new_cmt_pos + arena->cmt_chunk_size - 1;
        new_cmt_pos_aligned -= new_cmt_pos_aligned % arena->cmt_chunk_size;
        sp_u64 new_cmt_pos_clamped = sp_min(new_cmt_pos_aligned, arena->res_size);
        sp_u8 *new_ptr = (sp_u8 *)arena + arena->cmt_pos;
        sp_u64 cmt_size = new_cmt_pos_clamped - arena->cmt_pos;
        bool   res = sp__memory_commit(new_ptr, cmt_size);
#ifdef SP_ARENA_TRACE
        arena->commit_calls += 1;
#endif
        if (!res) {
#ifdef SP_ARENA_TRACE
            arena->failed_commit_calls += 1;
#endif
            return NULL;
        }
        SP_VG_NOACCESS((sp_u8 *)arena + arena->cmt_pos, cmt_size);
        arena->cmt_pos = new_cmt_pos_clamped;
#ifdef SP_ARENA_TRACE
        arena->peak_cmt = sp_max(arena->cmt_pos, arena->peak_cmt);
#endif
    }
    void *out = NULL;
    if (arena->cmt_pos >= next_pos) {
        out = (sp_u8 *)arena + prev_pos;
        SP_VG_NOACCESS((sp_u8 *)arena + arena->pos, prev_pos - arena->pos); // padding
        SP_VG_MEMPOOL_ALLOC(arena, out, size);
        arena->pos = next_pos;
        SP_VG_DEFINED(out, size); // NOTE: memset occurs in another place
        if (size_to_zero > 0) {
            memset(out, 0, size_to_zero);
        }
#ifdef SP_ARENA_TRACE
        arena->bytes_pushed += size;
        arena->zeroed_bytes += size_to_zero;
        arena->push_count += 1;
        arena->peak_pos = sp_max(arena->pos, arena->peak_pos);
#endif
    }
    return out;
}

SP_ARENA_DEF void *sp_arena_realloc(SP_Arena *arena, void *ptr, size_t size, size_t old_size, size_t align)
{
    if (arena == NULL) return NULL;
    if (ptr == NULL && size > 0) return sp_arena_push_aligned(arena, size, align, true);
    if (ptr == NULL || size == 0 || old_size == 0) return NULL;
    if (size <= old_size) return ptr;
    if ((sp_u8 *)ptr + old_size == (sp_u8 *)arena + arena->pos) {
        if (sp_arena_push_aligned(arena, size - old_size, SP_ALIGNOF(sp_u8), true)) {
#ifdef SP_ARENA_TRACE
            arena->bytes_realloced += size - old_size;
#endif
            return ptr;
        }
        return NULL;
    }
    sp_u8 *new_ptr = sp_arena_push_aligned(arena, size, align, true);
    if (new_ptr != NULL) {
        memcpy(new_ptr, ptr, old_size);
#ifdef SP_ARENA_TRACE
        arena->bytes_realloced += size;
#endif
    }
    return new_ptr;
}

SP_ARENA_DEF void sp_arena_pop(SP_Arena *arena, sp_u64 size)
{
    size = sp_min(size, arena->pos - SP_ARENA_HEADER_SIZE);
    arena->pos -= size;
#ifdef SP_ARENA_TRACE
    arena->bytes_popped += size;
#endif
    SP_VG_MEMPOOL_TRIM(arena, arena, arena->pos);
}

SP_ARENA_DEF void sp_arena_pop_to(SP_Arena *arena, sp_u64 pos)
{
    sp_u64 size = pos < arena->pos ? arena->pos - pos : 0;
    sp_arena_pop(arena, size);
}

SP_ARENA_DEF void sp_arena_clear(SP_Arena *arena)
{
#ifdef SP_ARENA_TRACE
    arena->clear_count += 1;
#endif
    sp_arena_pop_to(arena, SP_ARENA_HEADER_SIZE);
}

SP_ARENA_DEF void sp_arena_shrink(SP_Arena *arena)
{
    if (arena == NULL) return;
    if (arena->pos < SP_ARENA_HEADER_SIZE) return;
    sp_u64 new_cmt_pos = arena->pos;
    sp_u64 new_cmt_pos_aligned = new_cmt_pos + arena->cmt_chunk_size - 1;
    new_cmt_pos_aligned -= new_cmt_pos_aligned % arena->cmt_chunk_size;
    sp_u64 new_cmt_pos_clamped = sp_min(new_cmt_pos_aligned, arena->res_size);
    if (new_cmt_pos_clamped >= arena->cmt_pos) return;
    sp_u64 cmt_size = arena->cmt_pos - new_cmt_pos_clamped;
    sp_u8 *new_ptr = (sp_u8 *)arena + new_cmt_pos_clamped;
    bool   res = sp__memory_decommit(new_ptr, cmt_size);
#ifdef SP_ARENA_TRACE
    arena->decommit_calls += 1;
#endif
    if (!res) {
#ifdef SP_ARENA_TRACE
        arena->failed_decommit_calls += 1;
#endif
        return;
    }
    arena->cmt_pos = new_cmt_pos_clamped;
    SP_VG_MEMPOOL_TRIM(arena, arena, arena->pos);
}

SP_ARENA_DEF SP_Arena *sp_arena_clone(SP_Arena *src)
{
    if (src == NULL) return NULL;
    SP_Arena *dst = sp_arena_create(src->res_size, src->cmt_chunk_size);
    if (dst == NULL) return NULL;
    sp_u64 hdr = SP_ARENA_HEADER_SIZE;
    if (src->pos == hdr) {
        return dst;
    }
    if (!sp_arena_push_aligned(dst, src->pos - hdr, SP_ALIGNOF(sp_u8), false)) {
        sp_arena_destroy(dst);
        return NULL;
    }
    memcpy((sp_u8 *)dst + hdr, (sp_u8 *)src + hdr, src->pos - hdr);
    return dst;
}

SP_ARENA_DEF bool sp_arena_copy(SP_Arena *dst, SP_Arena *src)
{
    if (src == NULL || dst == NULL) return false;
    sp_u64 hdr = SP_ARENA_HEADER_SIZE;
    if (src->pos == hdr) {
        return false;
    }
    sp_u64 dst_cmt_pos = dst->cmt_pos;
    sp_u64 dst_pos = dst->cmt_pos;
    sp_arena_clear(dst);
    if (!sp_arena_push_aligned(dst, src->pos - hdr, SP_ALIGNOF(sp_u8), false)) {
        dst->cmt_pos = dst_cmt_pos;
        dst->pos = dst_pos;
        return false;
    }
    memcpy((sp_u8 *)dst + hdr, (sp_u8 *)src + hdr, src->pos - hdr);
    return true;
}

SP_ARENA_DEF SP_TempArena sp_arena_temp_begin(SP_Arena *arena)
{
    return (SP_TempArena) { .arena = arena, .pos = arena->pos };
}

void sp_arena_temp_end(SP_TempArena temp)
{
    sp_arena_pop_to(temp.arena, temp.pos);
}

static SP_THREAD_LOCAL SP_Arena *_sp_scratch_arenas[2] = { NULL, NULL };

SP_ARENA_DEF SP_TempArena sp_arena_scratch_get(SP_Arena **conflicts, sp_u32 conflicts_count)
{
    if (_sp_scratch_arenas[0] == NULL) {
        for (sp_i32 i = 0; i < (sp_i32)SP_ARRAY_LEN(_sp_scratch_arenas); i++) {
            SP_Arena *arena = sp_arena_create(
                SP_ARENA_SCRATCH_RESERVE_SIZE_DEFAULT,
                SP_ARENA_SCRATCH_COMMIT_SIZE_DEFAULT);
            if (arena == NULL) return (SP_TempArena) { 0 };
            _sp_scratch_arenas[i] = arena;
        }
    }
    sp_i32 scratch_index = -1;

    for (sp_i32 i = 0; i < (sp_i32)SP_ARRAY_LEN(_sp_scratch_arenas); i++) {
        bool conflict_found = false;

        for (sp_u32 j = 0; j < conflicts_count; j++) {
            if (_sp_scratch_arenas[i] == conflicts[j]) {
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
        return (SP_TempArena) { 0 };
    }
    return sp_arena_temp_begin(_sp_scratch_arenas[scratch_index]);
}

SP_ARENA_DEF void sp_arena_scratch_release(SP_TempArena scratch)
{
    sp_arena_temp_end(scratch);
}

#endif // SP_ARENA_IMPLEMENTATION_GUARD_
#endif // SP_ARENA_IMPLEMENTATION

#ifndef SP_ARENA_STRIP_PREFIX_GUARD_
#define SP_ARENA_STRIP_PREFIX_GUARD_
#ifndef SP_ARENA_NOSTRIP_PREFIX
#define Arena                        SP_Arena
#define TempArena                    SP_TempArena
#define arena_create                 sp_arena_create
#define arena_destroy                sp_arena_destroy
#define arena_push                   sp_arena_push
#define arena_push_aligned           sp_arena_push_aligned
#define arena_realloc                sp_arena_realloc
#define arena_pop                    sp_arena_pop
#define arena_pop_to                 sp_arena_pop_to
#define arena_clear                  sp_arena_clear
#define arena_shrink                 sp_arena_shrink
#define arena_clone                  sp_arena_clone
#define arena_copy                   sp_arena_copy
#define arena_temp_begin             sp_arena_temp_begin
#define arena_temp_end               sp_arena_temp_end
#define arena_scratch_get            sp_arena_scratch_get
#define arena_scratch_release        sp_arena_scratch_release
#define arena_push_struct            sp_arena_push_struct
#define arena_push_struct_nz         sp_arena_push_struct_nz
#define arena_push_struct_aligned    sp_arena_push_struct_aligned
#define arena_push_struct_aligned_nz sp_arena_push_struct_aligned_nz
#define arena_push_array             sp_arena_push_array
#define arena_push_array_nz          sp_arena_push_array_nz
#define arena_push_array_aligned     sp_arena_push_array_aligned
#define arena_push_array_aligned_nz  sp_arena_push_array_aligned_nz
#endif // SP_ARENA_NOSTRIP_PREFIX
#endif // SP_ARENA_STRIP_PREFIX_GUARD_
