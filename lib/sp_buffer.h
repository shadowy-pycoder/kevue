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
#ifndef SP_BUFFER_H_
#define SP_BUFFER_H_

#ifndef SP_BUFFER_DEF
#define SP_BUFFER_DEF
#endif // SP_BUFFER_DEF

#include "sp_utils.h"

typedef struct SP_Buffer {
    sp_u8 *ptr;
    sp_u64 size;
    sp_u64 offset;
    sp_u64 capacity; // defaults to SP_BUFFER_INIT_CAP
    void  *ctx; // allocator specific data
} SP_Buffer;

/**
 * @brief Creates a new buffer with the specified initial capacity.
 *
 * Memory is allocated using SP_MALLOC.
 *
 * @param ctx       Allocator specific data.
 * @param capacity  Initial buffer capacity in bytes.
 *
 * @return Pointer to a newly created buffer, or NULL on failure.
 */
SP_BUFFER_DEF SP_Buffer *sp_buffer_create(void *ctx, sp_u64 capacity);

/**
 * @brief Destroys a buffer and releases all associated resources.
 *
 * @param buf  Buffer to destroy.
 * @pre Buffer should be allocated with sp_buffer_create
 */
SP_BUFFER_DEF void sp_buffer_destroy(SP_Buffer *buf);

/**
 * @brief Appends data to the end of the buffer.
 *
 * The buffer grows automatically if necessary.
 *
 * @param buf   Target buffer.
 * @param data  Data to append.
 * @param n     Number of bytes to append.
 *
 * @return Number of bytes appended.
 */
SP_BUFFER_DEF sp_u64 sp_buffer_append(SP_Buffer *buf, const void *data, sp_u64 n);

/**
 * @brief Appends a printf-style formatted data to the end of the buffer.
 *
 * The buffer grows automatically if necessary.
 *
 * @param fmt  printf-style formatted data to append.
 * @param ...  Arguments matching the format specifiers.
 *
 * @return Number of bytes appended.
 */
SP_BUFFER_DEF sp_u64 sp_buffer_appendf(SP_Buffer *buf, const char *fmt, ...) SP_PRINTF_FORMAT(2, 3);

/**
 * @brief Writes data to the start of the buffer.
 *
 * Advances the buffer size by @p n bytes.
 *
 * @param buf   Target buffer.
 * @param data  Data to write.
 * @param n     Number of bytes to write.
 *
 * @return Number of bytes written.
 */
SP_BUFFER_DEF sp_u64 sp_buffer_write(SP_Buffer *buf, const void *data, sp_u64 n);

/**
 * @brief Writes a printf-style formatted data to the start of the buffer.
 *
 * @param buf   Target buffer.
 * @param data  printf-style formatted data to write.
 * @param ...   Arguments matching the format specifiers.
 *
 * @return Number of bytes written.
 */
SP_BUFFER_DEF sp_u64 sp_buffer_writef(SP_Buffer *buf, const char *fmt, ...) SP_PRINTF_FORMAT(2, 3);

/**
 * @brief Reads a single byte from the buffer.
 *
 * Advances the read position by one byte.
 *
 * @param buf  Source buffer.
 *
 * @return The byte read or EOF if no data is available.
 */
SP_BUFFER_DEF char sp_buffer_read_byte(SP_Buffer *buf);

/**
 * @brief Advances the read position by one byte.
 *
 * @param buf  Source buffer.
 */
SP_BUFFER_DEF void sp_buffer_read_advance(SP_Buffer *buf);

/**
 * @brief Peeks at the next byte in the buffer without advancing the read position.
 *
 * @param buf  Source buffer.
 *
 * @return The next byte or EOF if no data is available.
 */
SP_BUFFER_DEF char sp_buffer_peek_byte(SP_Buffer *buf);

/**
 * @brief Reads bytes from the buffer until a delimiter is encountered.
 *
 * Bytes are copied into @p out until the character @p until is found
 * or the buffer is exhausted. Caller should check the first unread byte from source buffer
 * (e.g. with `sp_buffer_peek_byte`) to determine if `until` was encountered.
 *
 * @param buf    Source buffer.
 * @param out    Output buffer receiving the data.
 * @param until  Delimiter character.
 */
SP_BUFFER_DEF void sp_buffer_read_until(SP_Buffer *buf, SP_Buffer *out, char until);

/**
 * @brief Checks whether the buffer has no unread data remaining.
 *
 * @param buf  Buffer to check.
 *
 * @return true if at EOF, false otherwise.
 */
SP_BUFFER_DEF bool sp_buffer_at_eof(SP_Buffer *buf);

/**
 * @brief Grows the buffer capacity to at least the specified amount.
 *
 * Existing data is preserved.
 *
 * @param buf  Buffer to grow.
 * @param n    Total number of bytes required.
 */
SP_BUFFER_DEF void sp_buffer_grow(SP_Buffer *buf, sp_u64 n);

/**
 * @brief Resets the buffer to an empty state.
 *
 * Read and write positions are reset, but allocated memory is retained.
 *
 * @param buf  Buffer to reset.
 */
SP_BUFFER_DEF void sp_buffer_reset(SP_Buffer *buf);

/**
 * @brief Move unread bytes to the beginning of @p buf.
 */
SP_BUFFER_DEF void sp_buffer_move_unread_bytes(SP_Buffer *buf);

/**
 * @brief Prints the contents of the buffer in hexadecimal form.
 *
 * @param buf  Buffer to print.
 */
SP_BUFFER_DEF void sp_buffer_print_hex(SP_Buffer *buf);

/**
 * @brief Finds the first occurrence of a needle in a buffer.
 *
 * An empty needle matches at index 0.
 *
 * @param buf          Target buffer.
 * @param needle       Data to look for.
 * @param needle_size  Data size in bytes.
 *
 * @return Byte offset of the first match, or -1 if not found.
 */
SP_BUFFER_DEF sp_i64 sp_buffer_index(SP_Buffer *buf, const void *needle, sp_u64 needle_size);

/**
 * @brief Finds the first occurrence of a needle in a buffer.
 *
 * An empty needle matches at index 0.
 *
 * @param buf          Target buffer.
 * @param offset       Byte offset to start from.
 * @param needle       Data to look for.
 * @param needle_size  Data size in bytes.
 *
 * @return Byte offset of the first match, or -1 if not found.
 */
SP_BUFFER_DEF sp_i64 sp_buffer_index_from_offset(SP_Buffer *buf, sp_u64 offset, const void *needle, sp_u64 needle_size);

/**
 * @brief Finds the last occurrence of a needle in a buffer.
 *
 * Overlapping matches are considered. An empty needle matches at the
 * size of buffer.
 *
 * @param buf          Target buffer.
 * @param needle       Data to look for.
 * @param needle_size  Data size in bytes.
 *
 * @return Byte offset of the last match, or -1 if not found.
 */
SP_BUFFER_DEF sp_i64 sp_buffer_last_index(SP_Buffer *buf, const void *needle, sp_u64 needle_size);

/**
 * @brief Checks whether a buffer contains a needle.
 *
 * Equivalent to sp_buffer_index(buf, needle, needle_size) >= 0.
 *
 * @param buf          Target buffer.
 * @param needle       Data to look for.
 * @param needle_size  Data size in bytes.
 *
 * @return true if needle occurs in buffer, false otherwise.
 */
SP_BUFFER_DEF bool sp_buffer_contains(SP_Buffer *buf, const void *needle, sp_u64 needle_size);

/**
 * @brief Finds the first occurrence of a byte in a buffer.
 *
 * @param buf Target buffer.
 * @param b   Byte to look for.
 *
 * @return Byte offset of the first match, or -1 if not found.
 */
SP_BUFFER_DEF sp_i64 sp_buffer_byte_index(SP_Buffer *buf, sp_u8 b);

/**
 * @brief Checks whether a buffer contains a byte.
 *
 * @param buf Target buffer.
 * @param b   Byte to look for.
 *
 * @return true if b occurs in buffer, false otherwise.
 */
SP_BUFFER_DEF bool sp_buffer_contains_byte(SP_Buffer *buf, sp_u8 b);

#endif // SP_BUFFER_H_

#ifdef SP_BUFFER_IMPLEMENTATION
#ifndef SP_BUFFER_IMPLEMENTATION_GUARD_
#define SP_BUFFER_IMPLEMENTATION_GUARD_
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

SP_BUFFER_DEF bool sp__buffer_capacity_reserve(SP_Buffer *buf, sp_u64 reserve_cap);
SP_BUFFER_DEF bool sp__buffer_capacity_reserve(SP_Buffer *buf, sp_u64 reserve_cap)
{
    if (buf->capacity == 0) buf->capacity = SP_BUFFER_INIT_CAP;
    sp_u64 initial_capacity = buf->capacity;
    while (buf->capacity < reserve_cap) {
        buf->capacity *= 2;
    }
    if (buf->ptr == NULL || buf->capacity > initial_capacity) {
        sp_u8 *new_ptr = (sp_u8 *)SP_REALLOC(buf->ctx, buf->ptr, buf->capacity * sizeof(*buf->ptr), initial_capacity * sizeof(*buf->ptr), SP_ALIGNOF(sp_u8));
        if (new_ptr == NULL) return false;
        buf->ptr = new_ptr;
    }
    return true;
}

SP_BUFFER_DEF SP_Buffer *sp_buffer_create(void *ctx, sp_u64 capacity)
{
    if (capacity == 0) capacity = SP_BUFFER_INIT_CAP;
    SP_Buffer *buf = (SP_Buffer *)SP_MALLOC(ctx, sizeof(SP_Buffer), SP_ALIGNOF(SP_Buffer));
    if (buf == NULL) return NULL;
    memset(buf, 0, sizeof(SP_Buffer));
    buf->ptr = (sp_u8 *)SP_MALLOC(ctx, sizeof(*buf->ptr) * capacity, SP_ALIGNOF(sp_u8));
    if (buf->ptr == NULL) {
        SP_FREE(ctx, buf);
        return NULL;
    }
    buf->capacity = capacity;
    buf->ctx = ctx;
    return buf;
}

SP_BUFFER_DEF void sp_buffer_destroy(SP_Buffer *buf)
{
    if (buf == NULL) return;
    SP_FREE(buf->ctx, buf->ptr);
    SP_FREE(buf->ctx, buf);
}

SP_BUFFER_DEF sp_u64 sp_buffer_append(SP_Buffer *buf, const void *data, sp_u64 n)
{
    if (buf == NULL || n == 0) return 0;
    if (buf->capacity == 0) buf->capacity = SP_BUFFER_INIT_CAP;
    if (!sp__buffer_capacity_reserve(buf, buf->size + n)) return 0;
    memcpy(buf->ptr + buf->size, data, n * sizeof(*buf->ptr));
    buf->size += n;
    return n;
}

SP_BUFFER_DEF sp_u64 sp_buffer_appendf(SP_Buffer *buf, const char *fmt, ...)
{
    if (buf == NULL) return 0;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n <= 0) return 0;
    sp_u64 len = (sp_u64)n;
    if (!sp__buffer_capacity_reserve(buf, buf->size + len + 1)) return 0;
    va_start(ap, fmt);
    n = vsnprintf((char *)buf->ptr + buf->size, (size_t)(len + 1), fmt, ap);
    va_end(ap);
    if (n < 0) {
        return 0;
    }
    buf->size += len;
    return len;
}

SP_BUFFER_DEF sp_u64 sp_buffer_write(SP_Buffer *buf, const void *data, sp_u64 n)
{
    if (buf == NULL || n == 0) return 0;
    if (!sp__buffer_capacity_reserve(buf, n)) return 0;
    memcpy(buf->ptr, data, n * sizeof(*buf->ptr));
    buf->size = n;
    return n;
}

SP_BUFFER_DEF sp_u64 sp_buffer_writef(SP_Buffer *buf, const char *fmt, ...)
{
    if (buf == NULL) return 0;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n <= 0) return 0;
    sp_u64 len = (sp_u64)n;
    if (!sp__buffer_capacity_reserve(buf, len + 1)) return 0;
    va_start(ap, fmt);
    n = vsnprintf((char *)buf->ptr, (size_t)(len + 1), fmt, ap);
    va_end(ap);
    if (n < 0) {
        return 0;
    }
    buf->size = len;
    return len;
}

SP_BUFFER_DEF char sp_buffer_read_byte(SP_Buffer *buf)
{
    if (sp_buffer_at_eof(buf)) return EOF;
    return (char)buf->ptr[buf->offset++];
}

SP_BUFFER_DEF void sp_buffer_read_advance(SP_Buffer *buf)
{
    if (buf == NULL) return;
    buf->offset++;
}

SP_BUFFER_DEF char sp_buffer_peek_byte(SP_Buffer *buf)
{
    if (sp_buffer_at_eof(buf)) return EOF;
    return (char)buf->ptr[buf->offset];
}

SP_BUFFER_DEF void sp_buffer_read_until(SP_Buffer *buf, SP_Buffer *out, char until)
{
    if (buf == NULL || out == NULL) return;
    char c;
    while ((c = (char)sp_buffer_peek_byte(buf)) != EOF) {
        if (c == until) break;
        sp_buffer_append(out, &c, sizeof(char));
        sp_buffer_read_advance(buf);
    }
}

SP_BUFFER_DEF bool sp_buffer_at_eof(SP_Buffer *buf)
{
    if (buf == NULL) return true;
    return buf->offset >= buf->size;
}

SP_BUFFER_DEF void sp_buffer_grow(SP_Buffer *buf, sp_u64 n)
{
    if (buf == NULL) return;
    if (n == 0 || buf->capacity >= n) return;
    sp_u8 *new_ptr = (sp_u8 *)SP_REALLOC(buf->ctx, buf->ptr, n * sizeof(*buf->ptr), buf->capacity * sizeof(*buf->ptr), SP_ALIGNOF(sp_u8));
    if (new_ptr == NULL) return;
    buf->ptr = new_ptr;
    buf->capacity = n;
}

SP_BUFFER_DEF void sp_buffer_reset(SP_Buffer *buf)
{
    if (buf == NULL) return;
    buf->size = 0;
    buf->offset = 0;
}

SP_BUFFER_DEF void sp_buffer_move_unread_bytes(SP_Buffer *buf)
{
    if (sp_buffer_at_eof(buf)) {
        sp_buffer_reset(buf);
        return;
    }
    if (buf->size == 0 || buf->offset == 0) return;
    memmove(buf->ptr, buf->ptr + buf->offset, (buf->size - buf->offset) * sizeof(*buf->ptr));
    buf->size = buf->size - buf->offset;
    buf->offset = 0;
}

SP_BUFFER_DEF void sp_buffer_print_hex(SP_Buffer *buf)
{
    if (buf == NULL) return;
    for (sp_u64 i = 0; i < buf->size; i++) printf("%02x ", buf->ptr[i]);
    printf("\n");
}

SP_BUFFER_DEF sp_i64 sp_buffer_index(SP_Buffer *buf, const void *needle, sp_u64 needle_size)
{
    if (buf == NULL || buf->ptr == NULL || needle == NULL) return -1;
    if (needle_size == 0) return 0;
    if (needle_size > buf->size) return -1;
    sp_u8 *cur = buf->ptr;
    sp_u8 *sv_end = buf->ptr + buf->size;
    sp_u8  needle_start = *(sp_u8 *)needle;
    while (true) {
        cur = (sp_u8 *)memchr(cur, needle_start, (size_t)(sv_end - cur));
        if (cur == NULL || (sp_u64)(sv_end - cur) < needle_size) return -1;
        if (needle_size == 1 || (memcmp(cur, needle, needle_size)) == 0) {
            return (sp_i64)(cur - buf->ptr);
        }
        cur++;
    }
    return -1;
}

SP_BUFFER_DEF sp_i64 sp_buffer_index_from_offset(SP_Buffer *buf, sp_u64 offset, const void *needle, sp_u64 needle_size)
{
    if (buf == NULL || buf->ptr == NULL || needle == NULL) return -1;
    if (offset > buf->size || buf->size - offset < needle_size) return -1;
    if (needle_size == 0) return (sp_i64)offset;
    sp_u8 *cur = buf->ptr + offset;
    sp_u8 *sv_end = buf->ptr + buf->size;
    sp_u8  needle_start = *(sp_u8 *)needle;
    while (true) {
        cur = (sp_u8 *)memchr(cur, needle_start, (size_t)(sv_end - cur));
        if (cur == NULL || (sp_u64)(sv_end - cur) < needle_size) return -1;
        if (needle_size == 1 || (memcmp(cur, needle, needle_size)) == 0) {
            return (sp_i64)(cur - buf->ptr);
        }
        cur++;
    }
    return -1;
}

SP_BUFFER_DEF sp_i64 sp_buffer_last_index(SP_Buffer *buf, const void *needle, sp_u64 needle_size)
{
    if (buf == NULL || buf->ptr == NULL || needle == NULL) return -1;
    if (needle_size == 0) return (sp_i64)buf->size;
    if (needle_size > buf->size) return -1;
    sp_i64 last_index = -1;
    sp_u8 *cur = buf->ptr;
    sp_u8 *sv_end = buf->ptr + buf->size;
    sp_u8  needle_start = *(sp_u8 *)needle;
    while (true) {
        cur = (sp_u8 *)memchr(cur, needle_start, (size_t)(sv_end - cur));
        if (cur == NULL || (sp_u64)(sv_end - cur) < needle_size) return last_index;
        if (needle_size == 1 || (memcmp(cur, needle, needle_size)) == 0) {
            last_index = (sp_i64)(cur - buf->ptr);
        }
        cur++;
    }
    return last_index;
}

SP_BUFFER_DEF bool sp_buffer_contains(SP_Buffer *buf, const void *needle, sp_u64 needle_size)
{
    return sp_buffer_index(buf, needle, needle_size) >= 0;
}

SP_BUFFER_DEF sp_i64 sp_buffer_byte_index(SP_Buffer *buf, sp_u8 b)
{
    if (buf == NULL || buf->ptr == NULL || buf->size == 0) return -1;
    sp_u8 *cur = (sp_u8 *)memchr(buf->ptr, b, buf->size);
    if (cur == NULL) return -1;
    return (sp_i64)(cur - buf->ptr);
}

SP_BUFFER_DEF bool sp_buffer_contains_byte(SP_Buffer *buf, sp_u8 b)
{
    return sp_buffer_byte_index(buf, b) >= 0;
}

#endif // SP_BUFFER_IMPLEMENTATION_GUARD_
#endif // SP_BUFFER_IMPLEMENTATION

#ifndef SP_BUFFER_STRIP_PREFIX_GUARD_
#define SP_BUFFER_STRIP_PREFIX_GUARD_
#ifndef SP_BUFFER_NOSTRIP_PREFIX
#define Buffer                   SP_Buffer
#define buffer_create            sp_buffer_create
#define buffer_destroy           sp_buffer_destroy
#define buffer_append            sp_buffer_append
#define buffer_appendf           sp_buffer_appendf
#define buffer_write             sp_buffer_write
#define buffer_writef            sp_buffer_writef
#define buffer_read_byte         sp_buffer_read_byte
#define buffer_read_advance      sp_buffer_read_advance
#define buffer_peek_byte         sp_buffer_peek_byte
#define buffer_read_until        sp_buffer_read_until
#define buffer_at_eof            sp_buffer_at_eof
#define buffer_grow              sp_buffer_grow
#define buffer_reset             sp_buffer_reset
#define buffer_move_unread_bytes sp_buffer_move_unread_bytes
#define buffer_print_hex         sp_buffer_print_hex
#define buffer_index             sp_buffer_index
#define buffer_index_from_offset sp_buffer_index_from_offset
#define buffer_last_index        sp_buffer_last_index
#define buffer_contains          sp_buffer_contains
#define buffer_byte_index        sp_buffer_byte_index
#define buffer_contains_byte     sp_buffer_contains_byte
#endif // SP_BUFFER_NOSTRIP_PREFIX
#endif // SP_BUFFER_STRIP_PREFIX_GUARD_
