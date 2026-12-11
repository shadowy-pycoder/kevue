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

#include <assert.h>

#include "../src/common.c"
#include "tests_common.h"

void test_arena_create(void)
{
    Arena *arena = kevue_arena_create(MiB(5), MiB(1));
    u32    page_size = get_page_size();
    assert(arena->res_size % page_size == 0);
    assert(arena->cmt_chunk_size % page_size == 0);
    assert(arena->cmt_pos == arena->cmt_chunk_size);
    assert(arena->pos == KEVUE_ARENA_HEADER_SIZE);
    kevue_arena_destroy(arena);
    printf("%s PASSED\n", __func__);
}

void test_arena_push(void)
{
    Arena *arena = kevue_arena_create(MiB(5), MiB(1));
    u32    page_size = get_page_size();
    struct Foo {
        int  a;
        bool b;
    };
    u64 old_pos = align_up_pow2(arena->pos, kevue_alignof(struct Foo));
    u64 old_cmt_pos = arena->cmt_pos;

    struct Foo *foo = (struct Foo *)kevue_arena_push_aligned(arena, sizeof(struct Foo), kevue_alignof(struct Foo), false);
    assert(foo != NULL);
    assert(arena->pos == old_pos + sizeof(struct Foo));
    assert(arena->cmt_pos == old_cmt_pos);
    kevue_arena_destroy(arena);
    printf("%s PASSED\n", __func__);
}

void run_tests()
{
    test_arena_create();
    test_arena_push();
}

int main(void)
{
    run_tests();
}
