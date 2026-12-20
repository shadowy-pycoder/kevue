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
 * @file tcmalloc_allocator.c
 * @brief tcmmaloc allocator implementation.
 */
#include <stddef.h>

static void *kevue_malloc(size_t size, size_t align, void *ctx);
static void *kevue_calloc(size_t n, size_t size, size_t align, void *ctx);
static void *kevue_realloc(void *ptr, size_t size, size_t old_size, size_t align, void *ctx);
static void *kevue_alloc_aligned(size_t size, size_t align, void *ctx);
static void kevue_free(void *ptr, void *ctx);

#ifdef USE_TCMALLOC
#include <gperftools/tcmalloc.h>

#include <allocator.h>
#include <sp_utils.h>

static void *kevue_malloc(size_t size, size_t align, void *ctx)
{
    UNUSED(align);
    UNUSED(ctx);
    return tc_malloc(size);
}

static void *kevue_calloc(size_t n, size_t size, size_t align, void *ctx)
{
    UNUSED(align);
    UNUSED(ctx);
    return tc_calloc(n, size);
}

static void *kevue_realloc(void *ptr, size_t size, size_t old_size, size_t align, void *ctx)
{
    UNUSED(old_size);
    UNUSED(align);
    UNUSED(ctx);
    return tc_realloc(ptr, size);
}

static void *kevue_alloc_aligned(size_t size, size_t align, void *ctx)
{
    UNUSED(ctx);
    return tc_memalign(align, size);
}

static void kevue_free(void *ptr, void *ctx)
{
    UNUSED(ctx);
    tc_free(ptr);
}

KevueAllocator kevue_tcmalloc_allocator = {
    .malloc = kevue_malloc,
    .calloc = kevue_calloc,
    .realloc = kevue_realloc,
    .alloc_aligned = kevue_alloc_aligned,
    .free = kevue_free,
    .ctx = NULL,
};
#endif
