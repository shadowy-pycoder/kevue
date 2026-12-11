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
 * @file dyna.h
 * @brief Dynamic array API.
 */
#pragma once

#include <assert.h>

#include <common.h>

// typedef struct DynamicArray {
//     T            *ptr;
//     u64          len;
//     u64          cap;
// } DynamicArray;

/**
 * @brief Initialize a dynamic array.
 */
#define kevue_dyna_init(_ma, dyna, capacity)                                                                              \
    do {                                                                                                                  \
        if ((dyna) != NULL) {                                                                                             \
            memset((dyna), 0, sizeof(*(dyna)));                                                                           \
            (dyna)->ptr = (_ma)->malloc((capacity) * sizeof(*(dyna)->ptr), kevue_expr_alignof(*(dyna)->ptr), (_ma)->ctx); \
            assert((dyna)->ptr != NULL);                                                                                  \
            (dyna)->cap = (capacity);                                                                                     \
        }                                                                                                                 \
    } while (0)

#define kevue_dyna_reserve(_ma, dyna, _reserve_cap)                                                \
    do {                                                                                           \
        if ((dyna)->cap == 0) (dyna)->cap = KEVUE_INIT_CAP;                                        \
        u64 initial_cap = (dyna)->cap;                                                             \
        while ((dyna)->cap < _reserve_cap) (dyna)->cap *= 2;                                       \
        if ((dyna)->ptr == NULL || (dyna)->cap > initial_cap) {                                    \
            (dyna)->ptr = (_ma)->realloc((dyna)->ptr, (dyna)->cap * sizeof(*(dyna)->ptr),          \
                initial_cap * sizeof(*(dyna)->ptr), kevue_expr_alignof(*(dyna)->ptr), (_ma)->ctx); \
            assert((dyna)->ptr != NULL);                                                           \
        }                                                                                          \
    } while (0)

/**
 * @brief Deinitialize a dynamic array.
 *
 * @pre Dynamic array must be initialized.
 */
#define kevue_dyna_deinit(_ma, dyna)                 \
    do {                                             \
        if ((dyna) != NULL && (dyna)->ptr != NULL) { \
            (_ma)->free((dyna)->ptr, (_ma)->ctx);    \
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
#define kevue_dyna_append(_ma, dyna, item)                  \
    do {                                                    \
        if ((dyna) != NULL) {                               \
            kevue_dyna_reserve(_ma, dyna, (dyna)->len + 1); \
            (dyna)->ptr[(dyna)->len++] = (item);            \
        }                                                   \
    } while (0)

/**
 * @brief Append new items to dynamic array.
 *
 * @pre Dynamic array must be initialized.
 *
 * Credits to https://github.com/tsoding/nob.h
 */
#define kevue_dyna_extend(_ma, dyna, _items, _items_count)                                      \
    do {                                                                                        \
        if ((dyna) != NULL) {                                                                   \
            kevue_dyna_reserve(_ma, dyna, (dyna)->len + (_items_count));                        \
            memcpy((dyna)->ptr + (dyna)->len, (_items), (_items_count) * sizeof(*(dyna)->ptr)); \
            (dyna)->len += (_items_count);                                                      \
        }                                                                                       \
    } while (0)

/**
 * @brief Remove item with @p index from dynamic array.
 *
 * @pre Dynamic array must be initialized.
 * @note Caller must ensure @p index is less than array length.
 * @note The order of items is not preserved after deletion.
 */
#define kevue_dyna_remove(dyna, index)                                 \
    do {                                                               \
        if ((dyna) != NULL && (dyna)->ptr != NULL) {                   \
            u64 index_to_remove = (index);                             \
            assert(index_to_remove < (dyna)->len);                     \
            (dyna)->ptr[index_to_remove] = (dyna)->ptr[--(dyna)->len]; \
        }                                                              \
    } while (0)

/**
 * @brief Remove and return last item from dynamic array.
 *
 * @pre Dynamic array must be initialized.
 * @note Caller must ensure array length is greater than 0.
 */

#define kevue_dyna_pop(dyna) (dyna)->ptr[assert((dyna)->len > 0), --(dyna)->len]

#if defined(__GNUC__) || defined(__clang__)
#if __clang__
#define kevue_dyna_foreach(dyna, it) for (__typeof__((dyna)->ptr) it = (dyna)->ptr; it < (dyna)->ptr + (dyna)->len; it++)
#else
#define kevue_dyna_foreach(dyna, it) for (typeof((dyna)->ptr) it = (dyna)->ptr; it < (dyna)->ptr + (dyna)->len; it++)
#endif
#else
#define kevue_dyna_foreach(dyna, T, it) for (T *it = (dyna)->ptr; it < (dyna)->ptr + (dyna)->len; it++)
#endif

#if defined(__GNUC__) || defined(__clang__)
#if __clang__
#define kevue_dyna_foreach_from_offset(dyna, it, offset) for (__typeof__((dyna)->ptr) it = (dyna)->ptr + (offset); it < (dyna)->ptr + (dyna)->len; it++)
#else
#define kevue_dyna_foreach_from_offset(dyna, it, offset) for (typeof((dyna)->ptr) it = (dyna)->ptr + (offset); it < (dyna)->ptr + (dyna)->len; it++)
#endif
#else
#define kevue_dyna_foreach_from_offset(dyna, T, it, offset) for (T *it = (dyna)->ptr + (offset); it < (dyna)->ptr + (dyna)->len; it++)
#endif

/**
 * @brief Increase dynamic array capacity up to @p n items.
 *
 * @pre Dynamic array must be initialized.
 */
#define kevue_dyna_grow(_ma, dyna, n)                                                                  \
    do {                                                                                               \
        if ((dyna) != NULL) {                                                                          \
            if ((dyna)->ptr == NULL || (dyna)->cap < (n)) {                                            \
                (dyna)->ptr = (_ma)->realloc((dyna)->ptr, (n) * sizeof(*(dyna)->ptr),                  \
                    (dyna)->cap * sizeof(*(dyna)->ptr), kevue_expr_alignof(*(dyna)->ptr), (_ma)->ctx); \
                assert((dyna)->ptr != NULL);                                                           \
                (dyna)->cap = (n);                                                                     \
            }                                                                                          \
        }                                                                                              \
    } while (0)

/**
 * @brief Increase dynamic array capacity by @p n items.
 *
 * @pre Dynamic array must be initialized.
 */
#define kevue_dyna_expand(_ma, dyna, n)                                                            \
    do {                                                                                           \
        if ((dyna) != NULL) {                                                                      \
            u64 initial_cap = (dyna)->cap;                                                         \
            (dyna)->cap += n;                                                                      \
            (dyna)->ptr = (_ma)->realloc((dyna)->ptr, (dyna)->cap * sizeof(*(dyna)->ptr),          \
                initial_cap * sizeof(*(dyna)->ptr), kevue_expr_alignof(*(dyna)->ptr), (_ma)->ctx); \
            assert((dyna)->ptr != NULL);                                                           \
        }                                                                                          \
    } while (0)
