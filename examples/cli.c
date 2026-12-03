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
 * @file cli.c
 * @brief kevue client CLI example.
 */

#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <unistd.h>

#define FLAG_IMPLEMENTATION
#include <flag.h>
#include <linenoise.h>

#include <buffer.h>
#include <client.h>
#include <common.h>
#include <kevue_string.h>

#define PING_INTERVAL_SECONDS 15
#define PROMPT_LENGTH         256
#define MAX_EVENTS            2

#ifndef HISTORY_PATH
#define HISTORY_PATH ".kevue_history"
#endif

typedef struct KevueClientParseResult {
    KevueCommand cmd;
    Buffer      *key;
    Buffer      *value;
} KevueClientParseResult;

static void kevue__usage(FILE *stream);
static void kevue__info(FILE *stream);
static bool parse_u64(const u8 *s, size_t len, u64 *out);
static bool kevue__parse_chunk(Buffer *buf, Buffer *out);
static void kevue__trim_left(Buffer *buf);
static KevueClientParseResult *kevue__parse_command_line(KevueAllocator *ma, Buffer *buf);
static void kevue__client_parse_result_destroy(KevueAllocator *ma, KevueClientParseResult *pr);
static void kevue__completion(const char *buf, linenoiseCompletions *lc);
static char *kevue__hints(const char *buf, int *color, int *bold);

static void kevue__usage(FILE *stream)
{
    kevue__info(stream);
    fprintf(stream, "Usage: kevue-cli [OPTIONS]\n");
    fprintf(stream, "OPTIONS:\n");
    flag_print_options(stream);
}

static void kevue__info(FILE *stream)
{
    printf(" _                            \n"
           "| |  _ ____ _   _ _   _  ____ \n"
           "| | / ) _  ) | | | | | |/ _  )\n"
           "| |< ( (/ / \\ V /| |_| ( (/ / \n"
           "|_| \\_)____) \\_/  \\____|\\____)\n");
    fprintf(stream, "kevue-cli v%s (built for %s %s)\n", VERSION, OS, ARCH);
    fprintf(stream, "GitHub: https://github.com/shadowy-pycoder/kevue\n\n");
}

static bool kevue__parse_chunk(Buffer *buf, Buffer *out)
{
    char c = (char)kevue_buffer_peek_byte(buf);
    switch (c) {
    case '"':
    case '\'':
    case '`':
        kevue_buffer_read_advance(buf);
        kevue_buffer_read_until(buf, out, c);
        if (kevue_buffer_peek_byte(buf) != c) return false;
        kevue_buffer_read_advance(buf);
        break;
    default:
        kevue_buffer_read_until(buf, out, ' ');
    }
    return true;
}

static bool parse_u64(const u8 *s, size_t len, u64 *out)
{
    if (len == 0) return false;
    u64 v = 0;
    for (size_t i = 0; i < len; i++) {
        u8 c = s[i];
        if (c < '0' || c > '9') return false;
        u64 d = c - '0';
        if (v > (UINT64_MAX - d) / 10) return false;
        v = v * 10 + d;
    }
    *out = v;
    return true;
}

static void kevue__trim_left(Buffer *buf)
{
    while (is_space((u8)kevue_buffer_peek_byte(buf))) kevue_buffer_read_advance(buf);
}

static void kevue__completion(const char *buf, linenoiseCompletions *lc)
{
    switch (buf[0]) {
    case 'g':
    case 'G':
        linenoiseAddCompletion(lc, "GET");
        break;
    case 's':
    case 'S':
        linenoiseAddCompletion(lc, "SET");
        break;
    case 'd':
    case 'D':
        linenoiseAddCompletion(lc, "DEL");
        break;
    case 'p':
    case 'P':
        linenoiseAddCompletion(lc, "PING");
        break;
    case 'c':
    case 'C':
        linenoiseAddCompletion(lc, "COUNT");
        break;
    case 'i':
    case 'I':
        linenoiseAddCompletion(lc, "ITEMS");
        break;
    case 'k':
    case 'K':
        linenoiseAddCompletion(lc, "KEYS");
        break;
    case 'v':
    case 'V':
        linenoiseAddCompletion(lc, "VALUES");
        break;
    default:
        linenoiseAddCompletion(lc, "GET");
        break;
    }
    return;
}

static char *kevue__hints(const char *buf, int *color, int *bold)
{
    if (!strncasecmp(buf, "GET ", 4)) {
        *color = 90;
        *bold = 0;
        return "key";
    }
    if (!strncasecmp(buf, "SET ", 4)) {
        *color = 90;
        *bold = 0;
        return "key value";
    }
    if (!strncasecmp(buf, "DEL ", 4)) {
        *color = 90;
        *bold = 0;
        return "key";
    }
    if (!strncasecmp(buf, "PING ", 5)) {
        *color = 90;
        *bold = 0;
        return "[message]";
    }
    if (!strncasecmp(buf, "ITEMS ", 6)) {
        *color = 90;
        *bold = 0;
        return "[n | offset limit]";
    }
    if (!strncasecmp(buf, "KEYS ", 4)) {
        *color = 90;
        *bold = 0;
        return "[n | offset limit]";
    }
    if (!strncasecmp(buf, "VALUES ", 7)) {
        *color = 90;
        *bold = 0;
        return "[n | offset limit]";
    }
    return NULL;
}

static KevueClientParseResult *kevue__parse_command_line(KevueAllocator *ma, Buffer *buf)
{
    // TODO: improve command dispatching
    KevueClientParseResult *pr = (KevueClientParseResult *)ma->malloc(sizeof(KevueClientParseResult), kevue_alignof(KevueClientParseResult), ma->ctx);
    if (pr == NULL) return NULL;
    memset(pr, 0, sizeof(*pr));
    pr->key = kevue_buffer_create(ma, BUF_SIZE);
    if (pr->key == NULL) {
        fprintf(stdout, "(error): Out of memory\n");
        kevue__client_parse_result_destroy(ma, pr);
        return NULL;
    }
    kevue__trim_left(buf);
    if (kevue_buffer_at_eof(buf)) {
        fprintf(stdout, "(error): Wrong arguments\n");
        kevue__client_parse_result_destroy(ma, pr);
        return NULL;
    }
    if (!kevue__parse_chunk(buf, pr->key)) {
        fprintf(stdout, "(error): Wrong arguments\n");
        kevue__client_parse_result_destroy(ma, pr);
        return NULL;
    }
    switch ((u8)pr->key->size) {
    case 3:
        if (kevue_command_compare(pr->key->ptr, (u8)pr->key->size, GET)) {
            pr->cmd = GET;
        } else if (kevue_command_compare(pr->key->ptr, (u8)pr->key->size, SET)) {
            pr->cmd = SET;
        } else if (kevue_command_compare(pr->key->ptr, (u8)pr->key->size, DEL)) {
            pr->cmd = DEL;
        } else {
            fprintf(stdout, "(error): Wrong command\n");
            kevue__client_parse_result_destroy(ma, pr);
            return NULL;
        }
        break;
    case 4:
        if (kevue_command_compare(pr->key->ptr, (u8)pr->key->size, PING)) {
            pr->cmd = PING;
        } else if (kevue_command_compare(pr->key->ptr, (u8)pr->key->size, KEYS)) {
            pr->cmd = KEYS;
        } else {
            fprintf(stdout, "(error): Wrong command\n");
            kevue__client_parse_result_destroy(ma, pr);
            return NULL;
        }
        break;
    case 5:
        if (kevue_command_compare(pr->key->ptr, (u8)pr->key->size, COUNT)) {
            pr->cmd = COUNT;
        } else if (kevue_command_compare(pr->key->ptr, (u8)pr->key->size, ITEMS)) {
            pr->cmd = ITEMS;
        } else {
            fprintf(stdout, "(error): Wrong command\n");
            kevue__client_parse_result_destroy(ma, pr);
            return NULL;
        }
        break;
    case 6:
        if (kevue_command_compare(pr->key->ptr, (u8)pr->key->size, VALUES)) {
            pr->cmd = VALUES;
        } else {
            fprintf(stdout, "(error): Wrong command\n");
            kevue__client_parse_result_destroy(ma, pr);
            return NULL;
        }
        break;
    default:
        fprintf(stdout, "(error): Wrong command\n");
        kevue__client_parse_result_destroy(ma, pr);
        return NULL;
    }
    u64 offset = buf->offset;
    kevue__trim_left(buf);
    if (buf->offset == offset && (pr->cmd != PING && pr->cmd != COUNT && pr->cmd != ITEMS && pr->cmd != KEYS && pr->cmd != VALUES)) {
        fprintf(stdout, "(error): Wrong number of arguments for '%s' command\n", kevue_command_to_string[pr->cmd]);
        kevue__client_parse_result_destroy(ma, pr);
        return NULL;
    }
    if (kevue_buffer_at_eof(buf) && (pr->cmd != PING && pr->cmd != COUNT && pr->cmd != ITEMS && pr->cmd != KEYS && pr->cmd != VALUES)) {
        fprintf(stdout, "(error): Wrong number of arguments for '%s' command\n", kevue_command_to_string[pr->cmd]);
        kevue__client_parse_result_destroy(ma, pr);
        return NULL;
    }
    kevue_buffer_reset(pr->key);
    // parse first argument
    offset = buf->offset;
    if (!kevue__parse_chunk(buf, pr->key)) {
        fprintf(stdout, "(error): Wrong arguments\n");
        kevue__client_parse_result_destroy(ma, pr);
        return NULL;
    }
    // check for commands with 0 arguments
    if (buf->offset != offset && (pr->cmd == COUNT)) {
        fprintf(stdout, "(error): Wrong number of arguments for '%s' command\n", kevue_command_to_string[pr->cmd]);
        kevue__client_parse_result_destroy(ma, pr);
        return NULL;
    }
    offset = buf->offset;
    kevue__trim_left(buf);
    if (buf->offset == offset && pr->cmd == SET) {
        fprintf(stdout, "(error): Wrong number of arguments for '%s' command\n", kevue_command_to_string[pr->cmd]);
        kevue__client_parse_result_destroy(ma, pr);
        return NULL;
    }
    if (kevue_buffer_at_eof(buf)) {
        if (pr->cmd == SET) {
            fprintf(stdout, "(error): Wrong number of arguments for '%s' command\n", kevue_command_to_string[pr->cmd]);
            kevue__client_parse_result_destroy(ma, pr);
            return NULL;
        }
    } else {
        // check for commands with 1 argument
        if (pr->cmd != SET && pr->cmd != ITEMS && pr->cmd != KEYS && pr->cmd != VALUES) {
            fprintf(stdout, "(error): Wrong number of arguments for '%s' command\n", kevue_command_to_string[pr->cmd]);
            kevue__client_parse_result_destroy(ma, pr);
            return NULL;
        }
    }
    pr->value = kevue_buffer_create(ma, BUF_SIZE);
    if (pr->value == NULL) {
        fprintf(stdout, "(error): Out of memory\n");
        kevue__client_parse_result_destroy(ma, pr);
        return NULL;
    }
    kevue_buffer_reset(pr->value);
    if (!kevue__parse_chunk(buf, pr->value)) {
        fprintf(stdout, "(error): Wrong arguments\n");
        kevue__client_parse_result_destroy(ma, pr);
        return NULL;
    }
    kevue__trim_left(buf);
    if (!kevue_buffer_at_eof(buf)) {
        fprintf(stdout, "(error): Wrong number of arguments for '%s' command\n", kevue_command_to_string[pr->cmd]);
        kevue__client_parse_result_destroy(ma, pr);
        return NULL;
    }
    return pr;
}

static void kevue__client_parse_result_destroy(KevueAllocator *ma, KevueClientParseResult *pr)
{
    kevue_buffer_destroy(pr->key);
    kevue_buffer_destroy(pr->value);
    ma->free(pr, ma->ctx);
}

int main(int argc, char **argv)
{
    KevueClientConfig conf = { 0 };

    bool *help = flag_bool("help", false, "Print this help message and exit");
    flag_str_var((char **)&conf.host, "host", KEVUE_HOST, "Server host");
    flag_str_var((char **)&conf.port, "port", KEVUE_PORT, "Server port");
    flag_str_var((char **)&conf.unix_path, "unix", "", "UNIX socket path");
    u64 *read_timeout = flag_uint64("read_timeout", READ_TIMEOUT, "Read timeout");
    u64 *write_timeout = flag_uint64("write_timeout", WRITE_TIMEOUT, "Write timeout");
    if (!flag_parse(argc, argv)) {
        kevue__usage(stderr);
        flag_print_error(stderr);
        exit(EXIT_FAILURE);
    }

    argc = flag_rest_argc();
    argv = flag_rest_argv();

    if (*help) {
        kevue__usage(stdout);
        exit(EXIT_SUCCESS);
    }
    conf.read_timeout = *(int *)read_timeout;
    conf.write_timeout = *(int *)write_timeout;
#if defined(USE_ARENA)
    KevueAllocator  arena_ma = kevue_allocator_from_arena_sizes(GiB(1), MiB(32));
    KevueAllocator *ma = &arena_ma;
    KevueAllocator  arena_temp = kevue_allocator_from_arena_sizes(MiB(64), MiB(1));
    KevueAllocator *temp = &arena_temp;
#else
    KevueAllocator *ma = kevue_allocator();
    KevueAllocator *temp = ma;
#endif
    KevueClient *kc = kevue_client_create(ma, &conf);
    if (kc == NULL) goto client_setup_failed;
    KevueResponse *resp = (KevueResponse *)ma->malloc(sizeof(*resp), kevue_alignof(KevueResponse), ma->ctx);
    if (resp == NULL) {
        kevue_client_destroy(kc);
        goto client_setup_failed;
    }
    memset(resp, 0, sizeof(*resp));
    if (!kevue_client_hello(kc, resp)) {
        print_err(generate_timestamp(), "%s", kevue_error_code_to_string[resp->err_code]);
        ma->free(resp, ma->ctx);
        kevue_client_destroy(kc);
        goto client_setup_failed;
    }
    struct epoll_event events[MAX_EVENTS] = { 0 };
    int                epfd = epoll_create1(0);
    if (epfd < 0) {
        print_err(generate_timestamp(), "Creating epoll file descriptor failed %s", strerror(errno));
        ma->free(resp, ma->ctx);
        kevue_client_destroy(kc);
        goto client_setup_failed;
    }
    int tfd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    if (tfd < 0) {
        print_err(generate_timestamp(), "Creating timer socket failed: %s", strerror(errno));
        close(epfd);
        ma->free(resp, ma->ctx);
        kevue_client_destroy(kc);
        goto client_setup_failed;
    }
    struct itimerspec timer = { 0 };
    timer.it_value.tv_sec = PING_INTERVAL_SECONDS;
    timer.it_interval.tv_sec = PING_INTERVAL_SECONDS;
    if (timerfd_settime(tfd, 0, &timer, NULL) < 0) {
        print_err(generate_timestamp(), "Setting timer failed: %s", strerror(errno));
        close(epfd);
        close(tfd);
        ma->free(resp, ma->ctx);
        kevue_client_destroy(kc);
        goto client_setup_failed;
    }
    struct epoll_event ev;
    ev.data.fd = tfd;
    ev.events = EPOLLIN;
    if (epoll_ctl(epfd, EPOLL_CTL_ADD, tfd, &ev) < 0) {
        print_err(generate_timestamp(), "Adding timer socket to epoll failed: %s", strerror(errno));
        close(epfd);
        close(tfd);
        ma->free(resp, ma->ctx);
        kevue_client_destroy(kc);
        goto client_setup_failed;
    }
    linenoiseSetCompletionCallback(kevue__completion);
    linenoiseSetHintsCallback(kevue__hints);
    linenoiseHistoryLoad(HISTORY_PATH);
    linenoiseSetMultiLine(1);

    kevue__info(stdout);
    bool unix = conf.unix_path != NULL && conf.unix_path[0] != '\0';
    if (unix) {
        print_info(generate_timestamp(), "[PID: %d] Connected to %s", getpid(), conf.unix_path);
    } else {
        print_info(generate_timestamp(), "[PID: %d] Connected to %s:%s", getpid(), conf.host, conf.port);
    }
    char prompt[PROMPT_LENGTH];
    int  n;
    if (unix) {
        n = snprintf(prompt, PROMPT_LENGTH - 1, "%s> ", conf.unix_path);
    } else {
        n = snprintf(prompt, PROMPT_LENGTH - 1, "%s:%s> ", conf.host, conf.port);
    }
    prompt[n] = '\0';
    Buffer *cmdline = kevue_buffer_create(ma, BUF_SIZE);
    if (cmdline == NULL) {
        print_err(generate_timestamp(), "Creating buffer for command line failed");
        close(epfd);
        close(tfd);
        ma->free(resp, ma->ctx);
        kevue_client_destroy(kc);
        goto client_setup_failed;
    }
    char *line;
    int   nready;
    bool  unrecoverable_error_occured = false;
    while (true) {
        if (unrecoverable_error_occured) goto client_close_fail;
        struct linenoiseState ls;

        char buf[BUF_SIZE];
        linenoiseEditStart(&ls, -1, -1, buf, sizeof(buf), prompt);
        ev.data.fd = ls.ifd;
        ev.events = EPOLLIN;
        if (epoll_ctl(epfd, EPOLL_CTL_ADD, ls.ifd, &ev) < 0) {
            fprintf(stdout, "(error): Adding ifd socket to epoll failed: %s\n", strerror(errno));
            linenoiseHide(&ls);
            goto client_close_fail;
        }
        bool editing_finished = false;
        while (!editing_finished) {
            errno = 0;
            nready = epoll_wait(epfd, events, MAX_EVENTS, -1);
            if (nready < 0) {
                if (errno == EINTR) continue;
                fprintf(stdout, "(error): Waiting for epoll failed: %s\n", strerror(errno));
                linenoiseHide(&ls);
                goto client_close_fail;
            }
            for (int i = 0; i < nready; i++) {
                if (events[i].events == 0) continue;
                if (events[i].events & EPOLLERR) {
                    linenoiseHide(&ls);
                    goto client_close_fail;
                }
                if (events[i].data.fd == tfd) {
                    if (!kevue_client_ping(kc, resp)) {
                        fprintf(stdout, "(error): Server closed connection\n");
                        linenoiseHide(&ls);
                        goto client_close_fail;
                    }
                    u64 exp;
                    i64 res = read(tfd, &exp, sizeof(exp));
                    UNUSED(res);
                    continue;
                }
                line = linenoiseEditFeed(&ls);
                if (line != linenoiseEditMore) {
                    // these errno are set by linenoise
                    if (errno == EAGAIN || errno == ENOENT) { // Ctrl+C  Ctrl+D hit
                        linenoiseHide(&ls);
                        fprintf(stdout, "Exit? (Y/n): ");
                        fflush(stdout);
                        int c = getchar();
                        if (c == 'Y' || c == 'y' || c == '\n') {
                            linenoiseHide(&ls);
                            goto client_close;
                        }
                        linenoiseShow(&ls);
                    } else {
                        editing_finished = true;
                    }
                }
            }
        }
        if (epoll_ctl(epfd, EPOLL_CTL_DEL, ls.ifd, NULL) < 0) {
            fprintf(stdout, "(error): Deleting ifd socket from epoll failed: %s\n", strerror(errno));
            linenoiseHide(&ls);
            goto client_close_fail;
        }
        linenoiseEditStop(&ls);
        if (line == NULL) break;
        if (line[0] == '\0') {
            free(line);
            continue;
        }
        // TODO: add help command
        if (!strncmp(line, "exit", 4) || !strncmp(line, "quit", 4) || !strncmp(line, "q", 1)) {
            free(line);
            goto client_close;
        }
        kevue_buffer_write(cmdline, line, strlen(line));
        KevueClientParseResult *pr = kevue__parse_command_line(temp, cmdline);
        if (pr == NULL) {
            free(line);
            kevue_buffer_reset(cmdline);
            continue;
        }
        linenoiseHide(&ls);
        bool res = false;
        switch (pr->cmd) {
        case GET:
            if (kevue_client_get(kc, resp, pr->key->ptr, (u16)pr->key->size)) {
                fwrite(resp->val->ptr, sizeof(*resp->val->ptr), resp->val_len, stdout);
                fwrite("\n", 1, 1, stdout);
            } else {
                if (resp->err_code == KEVUE_ERR_NOT_FOUND) {
                    fprintf(stdout, "(not found)\n");
                } else {
                    fprintf(stdout, "(error): %s\n", kevue_error_code_to_string[resp->err_code]);
                    unrecoverable_error_occured = true;
                }
            }
            break;
        case SET:
            if (kevue_client_set(kc, resp, pr->key->ptr, (u16)pr->key->size, pr->value->ptr, (u16)pr->value->size)) {
                fprintf(stdout, "(ok)\n");
            } else {
                fprintf(stdout, "(error): %s\n", kevue_error_code_to_string[resp->err_code]);
                unrecoverable_error_occured = true;
            }
            break;
        case DEL:
            if (kevue_client_del(kc, resp, pr->key->ptr, (u16)pr->key->size)) {
                fprintf(stdout, "(ok)\n");
            } else {
                if (resp->err_code == KEVUE_ERR_NOT_FOUND) {
                    fprintf(stdout, "(not found)\n");
                } else {
                    fprintf(stdout, "(error): %s\n", kevue_error_code_to_string[resp->err_code]);
                    unrecoverable_error_occured = true;
                }
            }
            break;
        case PING:
            if (kevue_client_ping_with_message(kc, resp, pr->key->ptr, (u16)pr->key->size)) {
                fwrite(resp->val->ptr, sizeof(*resp->val->ptr), resp->val_len, stdout);
                fwrite("\n", 1, 1, stdout);
            } else {
                fprintf(stdout, "(error): %s\n", kevue_error_code_to_string[resp->err_code]);
                unrecoverable_error_occured = true;
            }
            break;
        case COUNT:
            if (kevue_client_count(kc, resp)) {
                u64 count;
                memcpy(&count, resp->val->ptr, sizeof(count));
                fprintf(stdout, "%lu\n", count);
            } else {
                fprintf(stdout, "(error): %s\n", kevue_error_code_to_string[resp->err_code]);
                unrecoverable_error_occured = true;
            }
            break;
        case ITEMS:
            if (pr->key->size > 0 && pr->value->size > 0) {
                u64 offset, limit;
                res = parse_u64(pr->key->ptr, pr->key->size, &offset);
                if (!res) {
                    fprintf(stderr, "(error): parse offset\n");
                    goto reset_cmdline;
                }
                res = parse_u64(pr->value->ptr, pr->value->size, &limit);
                if (!res) {
                    fprintf(stderr, "(error): parse limit\n");
                    goto reset_cmdline;
                }
                res = kevue_client_items_offset(kc, resp, offset, limit);
            } else if (pr->key->size > 0) {
                print_expr_val("%lu", pr->key->size);
                u64 num;
                res = parse_u64(pr->key->ptr, pr->key->size, &num);
                if (!res) {
                    fprintf(stderr, "(error): parse n\n");
                    goto reset_cmdline;
                }
                res = kevue_client_items_n(kc, resp, num);
            } else {
                res = kevue_client_items(kc, resp);
            }
            if (res) {
                if (resp->val_len == 0) {
                    fprintf(stdout, "(empty)\n");
                } else {
                    u64  v;
                    u64  size_v = sizeof(v);
                    u64  count = 0;
                    char c[64];
                    while (resp->val->offset + size_v < resp->val_len) {
                        memcpy(&v, resp->val->ptr + resp->val->offset, size_v);
                        resp->val->offset += size_v;
                        int clen = snprintf(c, sizeof(c), "%zu) ", count);
                        fwrite(c, 1, (size_t)clen, stdout);
                        fwrite(resp->val->ptr + resp->val->offset, sizeof(*resp->val->ptr), v, stdout);
                        fwrite("\n", 1, 1, stdout);
                        resp->val->offset += v;
                        memcpy(&v, resp->val->ptr + resp->val->offset, size_v);
                        resp->val->offset += size_v;
                        clen = snprintf(c, sizeof(c), "%zu) ", count);
                        fwrite(c, 1, (size_t)clen, stdout);
                        fwrite(resp->val->ptr + resp->val->offset, sizeof(*resp->val->ptr), v, stdout);
                        fwrite("\n", 1, 1, stdout);
                        resp->val->offset += v;
                        count++;
                    }
                }
            } else {
                fprintf(stdout, "(error): %s\n", kevue_error_code_to_string[resp->err_code]);
                unrecoverable_error_occured = true;
            }
            break;
        case KEYS:
            if (pr->key->size > 0 && pr->value->size > 0) {
                u64 offset, limit;
                res = parse_u64(pr->key->ptr, pr->key->size, &offset);
                if (!res) {
                    fprintf(stderr, "(error): parse offset\n");
                    goto reset_cmdline;
                }
                res = parse_u64(pr->value->ptr, pr->value->size, &limit);
                if (!res) {
                    fprintf(stderr, "(error): parse limit\n");
                    goto reset_cmdline;
                }
                res = kevue_client_keys_offset(kc, resp, offset, limit);
            } else if (pr->key->size > 0) {
                print_expr_val("%lu", pr->key->size);
                u64 num;
                res = parse_u64(pr->key->ptr, pr->key->size, &num);
                if (!res) {
                    fprintf(stderr, "(error): parse n\n");
                    goto reset_cmdline;
                }
                res = kevue_client_keys_n(kc, resp, num);
            } else {
                res = kevue_client_keys(kc, resp);
            }
            if (res) {
                if (resp->val_len == 0) {
                    fprintf(stdout, "(empty)\n");
                } else {
                    u64  v;
                    u64  size_v = sizeof(v);
                    u64  count = 0;
                    char c[64];
                    while (resp->val->offset + size_v < resp->val_len) {
                        memcpy(&v, resp->val->ptr + resp->val->offset, size_v);
                        resp->val->offset += size_v;
                        int clen = snprintf(c, sizeof(c), "%zu) ", count);
                        fwrite(c, 1, (size_t)clen, stdout);
                        fwrite(resp->val->ptr + resp->val->offset, sizeof(*resp->val->ptr), v, stdout);
                        fwrite("\n", 1, 1, stdout);
                        resp->val->offset += v;
                        count++;
                    }
                }
            } else {
                fprintf(stdout, "(error): %s\n", kevue_error_code_to_string[resp->err_code]);
                unrecoverable_error_occured = true;
            }
            break;
        case VALUES:
            if (pr->key->size > 0 && pr->value->size > 0) {
                u64 offset, limit;
                res = parse_u64(pr->key->ptr, pr->key->size, &offset);
                if (!res) {
                    fprintf(stderr, "(error): parse offset\n");
                    goto reset_cmdline;
                }
                res = parse_u64(pr->value->ptr, pr->value->size, &limit);
                if (!res) {
                    fprintf(stderr, "(error): parse limit\n");
                    goto reset_cmdline;
                }
                res = kevue_client_values_offset(kc, resp, offset, limit);
            } else if (pr->key->size > 0) {
                print_expr_val("%lu", pr->key->size);
                u64 num;
                res = parse_u64(pr->key->ptr, pr->key->size, &num);
                if (!res) {
                    fprintf(stderr, "(error): parse n\n");
                    goto reset_cmdline;
                }
                res = kevue_client_values_n(kc, resp, num);
            } else {
                res = kevue_client_values(kc, resp);
            }
            if (res) {
                if (resp->val_len == 0) {
                    fprintf(stdout, "(empty)\n");
                } else {
                    u64  v;
                    u64  size_v = sizeof(v);
                    u64  count = 0;
                    char c[64];
                    while (resp->val->offset + size_v < resp->val_len) {
                        memcpy(&v, resp->val->ptr + resp->val->offset, size_v);
                        resp->val->offset += size_v;
                        int clen = snprintf(c, sizeof(c), "%zu) ", count);
                        fwrite(c, 1, (size_t)clen, stdout);
                        fwrite(resp->val->ptr + resp->val->offset, sizeof(*resp->val->ptr), v, stdout);
                        fwrite("\n", 1, 1, stdout);
                        resp->val->offset += v;
                        count++;
                    }
                }
            } else {
                fprintf(stdout, "(error): %s\n", kevue_error_code_to_string[resp->err_code]);
                unrecoverable_error_occured = true;
            }
            break;
        case HELLO:
            UNREACHABLE("HELLO command shouldn't be handled in parser");
        case KEVUE_CMD_MAX:
            UNREACHABLE("KEVUE_CMD_MAX command shouldn't be handled in parser");
        default:
            UNREACHABLE("Possibly forgot to add new command to switch case");
        }
    reset_cmdline:
        fflush(stdout);
        kevue_buffer_reset(cmdline);
        kevue__client_parse_result_destroy(temp, pr);
        linenoiseHistoryAdd(line); // Add to the history.
        linenoiseHistorySave(HISTORY_PATH); /* Save the history on disk. */
        free(line);
#if defined(USE_ARENA)
        kevue_arena_clear(temp->ctx);
#endif
    }
client_close:
    close(epfd);
    close(tfd);
    kevue_buffer_destroy(cmdline);
    kevue_buffer_destroy(resp->val);
    ma->free(resp, ma->ctx);
    kevue_client_destroy(kc);
#if defined(USE_ARENA)
    kevue_arena_destroy(ma->ctx);
    kevue_arena_destroy(temp->ctx);
#endif
    exit(EXIT_SUCCESS);
client_close_fail:
    close(epfd);
    close(tfd);
    kevue_buffer_destroy(cmdline);
    kevue_buffer_destroy(resp->val);
    ma->free(resp, ma->ctx);
    kevue_client_destroy(kc);
client_setup_failed:
#if defined(USE_ARENA)
    kevue_arena_destroy(ma->ctx);
    kevue_arena_destroy(temp->ctx);
#endif
    exit(EXIT_FAILURE);
}
