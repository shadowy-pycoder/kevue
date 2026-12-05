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
 * @file server.c
 * @brief kevue server implementation.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#define FLAG_IMPLEMENTATION
#include <flag.h>

#include <allocator.h>
#include <buffer.h>
#include <common.h>
#include <dyna.h>
#include <protocol.h>
#include <server.h>
#include <threaded_hashmap.h> // TODO: guard by macro

#if defined(SINGLE_THREADED_TCP_SERVER) && defined(SINGLE_THREADED_UNIX_SERVER)
#error "You can define only one type of single threaded server at a time"
#endif
#if defined(SINGLE_THREADED_TCP_SERVER) || defined(SINGLE_THREADED_UNIX_SERVER)
#if !defined(__HASHMAP_SINGLE_THREADED)
#error "You must define __HASHMAP_SINGLE_THREADED"
#endif
#if defined(SINGLE_THREADED_TCP_SERVER)
#define KEVUE_TCP_SERVER_WORKERS  1
#define KEVUE_UNIX_SERVER_WORKERS 0
#endif
#if defined(SINGLE_THREADED_UNIX_SERVER)
#define KEVUE_TCP_SERVER_WORKERS  0
#define KEVUE_UNIX_SERVER_WORKERS 1
#endif
#endif

#define KEVUE_MAX_SERVER_WORKERS 256

#ifndef KEVUE_TCP_SERVER_WORKERS
#define KEVUE_TCP_SERVER_WORKERS 10
#endif

#ifndef KEVUE_UNIX_SERVER_WORKERS
#define KEVUE_UNIX_SERVER_WORKERS 1
#endif

#ifndef KEVUE_CONNECTION_POOL_CHUNK_SIZE
#define KEVUE_CONNECTION_POOL_CHUNK_SIZE 128U
#endif

_Static_assert(KEVUE_TCP_SERVER_WORKERS >= 0, "KEVUE_TCP_SERVER_WORKERS must be greater than or equal to 0");
_Static_assert(KEVUE_UNIX_SERVER_WORKERS >= 0 && KEVUE_UNIX_SERVER_WORKERS <= 1, "KEVUE_UNIX_SERVER_WORKERS must be either 0 or 1");
_Static_assert(KEVUE_TCP_SERVER_WORKERS + KEVUE_UNIX_SERVER_WORKERS > 0, "KEVUE_TCP_SERVER_WORKERS + KEVUE_UNIX_SERVER_WORKERS must be greater than 0");
_Static_assert(is_pow2(KEVUE_CONNECTION_POOL_CHUNK_SIZE), "KEVUE_CONNECTION_POOL_CHUNK_SIZE must be a power of two");

#define MAX_EVENTS    500
#define EPOLL_TIMEOUT (30 * 1000)

static pthread_barrier_t start_barrier;

bool shutting_down = false;

typedef struct sockaddr_storage SockAddr;
typedef struct Address          Address;
typedef struct Socket           Socket;
typedef struct KevueConnection  KevueConnection;
typedef struct ConnectionPool   ConnectionPool;

struct KevueServer {
    const u8       *host;
    const u8       *port;
    const u8       *unix_path;
    int             tcp_workers;
    int             unix_workers;
    int            *fds;
    pthread_t      *threads;
    int             efd;
    HashMap        *hm;
    ConnectionPool *pool;
    KevueAllocator *ma;
};

struct Address {
    int port;
    u8  addr_str[INET6_ADDRSTRLEN];
};

struct Socket {
    int              fd;
    KevueConnection *c;
};

struct KevueConnection {
    Socket  *sock;
    Address *addr;
    Buffer  *rbuf;
    Buffer  *wbuf;
    Buffer  *hmbuf;
    u64      id;
    bool     handshake_done;
    bool     closed;
} KEVUE_ATTR_ALIGN(64);

#if defined(USE_ARENA)
_Static_assert(sizeof(KevueConnection) == 64, "");
_Static_assert(kevue_alignof(KevueConnection) == 64, "");
#endif

typedef struct EpollServerArgs {
    int            *ssock;
    int            *esock;
    HashMap        *hm;
    ConnectionPool *pool;
    KevueAllocator *ma;
} EpollServerArgs;

typedef struct ConnList {
    KevueConnection **ptr;
    u64               len;
    u64               cap;
} ConnList;

typedef struct FreeConnList {
    u64 *ptr;
    u64  len;
    u64  cap;
} FreeConnList;

struct ConnectionPool {
    ConnList        conn_list;
    FreeConnList    free_list;
    u64             chunk_size;
    KevueAllocator *ma;
#ifdef TRACE
    u64 chunks_alloced, peak_conn_count;
    u64 num_gets, num_puts;
#endif
};

static int kevue__setnonblocking(int fd);
static int kevue__epoll_add(int epfd, Socket *sock, u32 events);
static int kevue__epoll_del(int epfd, Socket *sock);
static void *kevue__handle_server_epoll(void *args);
static int kevue__create_server_sock(u8 *host, u8 *port, u64 recv_buf_size, u64 send_buf_size, bool check);
static int kevue__create_server_unix_sock(u8 *path, u64 recv_buf_size, u64 send_buf_size);
static bool kevue__connection_new(KevueAllocator *ma, KevueConnection *c, u64 id);
static bool kevue__connection_init(KevueConnection *c, int sock, SockAddr addr);
static void kevue__connection_cleanup(ConnectionPool *pool, int epfd, Socket *sock, struct epoll_event *events, int idx, int nready);
static void kevue__connection_close(KevueConnection *c);
static void kevue__connection_destroy(KevueAllocator *ma, KevueConnection *c);
static bool kevue__connection_setup(ConnectionPool *pool, int epfd, int sock, SockAddr addr);
static ConnectionPool *kevue__connection_pool_create(KevueAllocator *ma);
static void kevue__connection_pool_destroy(ConnectionPool *pool);
static KevueConnection *kevue__connection_pool_get(ConnectionPool *pool);
static bool kevue__connection_pool_put(ConnectionPool *pool, KevueConnection *c);
static void kevue__response_populate_from_hashmap(KevueConnection *c, KevueRequest *req, KevueResponse *resp, HashMap *hm, Buffer *hmbuf);
static void kevue__dispatch_client_events(Socket *sock, u32 events, HashMap *hm, bool closing);
static bool kevue__handle_read(KevueConnection *c);
static bool kevue__handle_read_exactly(KevueConnection *c, u64 n);
static bool kevue__handle_write(KevueConnection *c);
static void kevue__signal_handler(int sig);
static void kevue__usage(FILE *stream);
static void kevue__info(FILE *stream);

static ConnectionPool *kevue__connection_pool_create(KevueAllocator *ma)
{
    ConnectionPool *pool = ma->malloc(sizeof(*pool), kevue_alignof(ConnectionPool), ma->ctx);
    if (pool == NULL) return NULL;
    memset(pool, 0, sizeof(*pool));
    pool->chunk_size = KEVUE_CONNECTION_POOL_CHUNK_SIZE;
    u64 chunk_size = pool->chunk_size;

    KevueConnection *conns = (KevueConnection *)ma->malloc(chunk_size * sizeof(*conns), kevue_alignof(KevueConnection), ma->ctx);
    if (conns == NULL) {
        print_err(generate_timestamp(), "Allocating memory for pool connections failed");
        ma->free(pool, ma->ctx);
        return NULL;
    }
    for (u64 i = 0; i < chunk_size; i++) {
        if (!kevue__connection_new(ma, &conns[i], i)) {
            print_err(generate_timestamp(), "Allocating memory for connection failed");
            /* leak conn allocations */
            ma->free(conns, ma->ctx);
            ma->free(pool, ma->ctx);
            return NULL;
        }
    }
    kevue_dyna_init(ma, &pool->conn_list, pool->chunk_size);
    if (pool->conn_list.ptr == NULL) {
        print_err(generate_timestamp(), "Allocating memory for pool connections list failed");
        for (u64 i = 0; i < chunk_size; i++) {
            kevue__connection_destroy(ma, &conns[i]);
        }
        ma->free(conns, ma->ctx);
        ma->free(pool, ma->ctx);
        return NULL;
    }
    KevueConnection **dst = pool->conn_list.ptr + pool->conn_list.len;
    for (u64 i = 0; i < chunk_size; i++) dst[i] = &conns[i];
    pool->conn_list.len += chunk_size;

#ifdef TRACE
    pool->chunks_alloced += 1;
#endif

    kevue_dyna_init(ma, &pool->free_list, pool->chunk_size);
    if (pool->conn_list.ptr == NULL) {
        print_err(generate_timestamp(), "Allocating memory for free connections list failed");
        kevue_dyna_deinit(ma, &pool->conn_list);
        for (u64 i = 0; i < chunk_size; i++) {
            kevue__connection_destroy(ma, &conns[i]);
        }
        ma->free(conns, ma->ctx);
        ma->free(pool, ma->ctx);
        return NULL;
    }
    u64 *fl_ptr = pool->free_list.ptr;
    for (u64 i = 0; i < chunk_size; i++) fl_ptr[i] = i;
    pool->free_list.len = chunk_size;
    pool->ma = ma;
    return pool;
}

static void kevue__connection_pool_destroy(ConnectionPool *pool)
{
    if (pool == NULL) return;
#ifdef TRACE
    print_trace(generate_timestamp());
    print_expr_val("%p", (void *)pool);
    print_expr_val("%zu", pool->chunks_alloced);
    print_expr_val("%zu", pool->peak_conn_count);
    print_expr_val("%zu", pool->num_gets);
    print_expr_val("%zu", pool->num_puts);
#endif
    kevue_dyna_foreach(&pool->conn_list, conn_ptr)
    {
        KevueConnection *c = *conn_ptr;
        kevue__connection_destroy(pool->ma, c);
    }
    // NOTE: each chunk_size idx contains valid pointer for dealloc
    for (u64 i = 0; i < pool->conn_list.len; i += pool->chunk_size) {
        pool->ma->free(pool->conn_list.ptr[i], pool->ma->ctx);
    }
    kevue_dyna_deinit(pool->ma, &pool->free_list);
    kevue_dyna_deinit(pool->ma, &pool->conn_list);
    pool->ma->free(pool, pool->ma->ctx);
}

static KevueConnection *kevue__connection_pool_get(ConnectionPool *pool)
{
    if (pool == NULL) return NULL;
    if (pool->free_list.len > 0) {
        u64 cidx = kevue_dyna_pop(&pool->free_list);
#ifdef TRACE
        pool->peak_conn_count = max(pool->peak_conn_count, pool->conn_list.len - pool->free_list.len);
        pool->num_gets += 1;
#endif
        return pool->conn_list.ptr[cidx];
    }
    u64 chunk_size = pool->chunk_size;
    kevue_dyna_expand(pool->ma, &pool->conn_list, chunk_size);
    KevueConnection *conns = (KevueConnection *)pool->ma->malloc(chunk_size * sizeof(*conns), kevue_alignof(KevueConnection), pool->ma->ctx);
    if (conns == NULL) {
        print_err(generate_timestamp(), "Allocating memory for pool connections failed");
        return NULL;
    }
    u64 last_idx = pool->conn_list.len;
    for (u64 i = 0; i < chunk_size; i++) {
        if (!kevue__connection_new(pool->ma, &conns[i], i + last_idx)) {
            print_err(generate_timestamp(), "Allocating memory for connection failed");
            pool->ma->free(conns, pool->ma->ctx);
            return NULL;
        }
    }
    KevueConnection **dst = pool->conn_list.ptr + pool->conn_list.len;
    for (u64 i = 0; i < chunk_size; i++) dst[i] = &conns[i];
    pool->conn_list.len += chunk_size;

    kevue_dyna_expand(pool->ma, &pool->free_list, chunk_size);
    u64 *fl_ptr = pool->free_list.ptr;
    for (u64 i = 0; i < chunk_size; i++) fl_ptr[i] = i + last_idx;
    pool->free_list.len += chunk_size;

    u64 cidx = kevue_dyna_pop(&pool->free_list);
#ifdef TRACE
    pool->chunks_alloced += 1;
    pool->peak_conn_count = max(pool->peak_conn_count, pool->conn_list.len - pool->free_list.len);
    pool->num_gets += 1;
#endif
    return pool->conn_list.ptr[cidx];
}

static bool kevue__connection_pool_put(ConnectionPool *pool, KevueConnection *c)
{
    if (pool == NULL || c == NULL) return false;
    if (c->id >= pool->conn_list.len) return false;
#ifdef TRACE
    pool->num_puts += 1;
#endif
    kevue_dyna_append(pool->ma, &pool->free_list, c->id);
    return true;
}

static int kevue__setnonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags == -1)
        return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static void *kevue__handle_server_epoll(void *args)
{
    pid_t tid = gettid();

    EpollServerArgs *esargs = (EpollServerArgs *)args;
    int              server_sock = *esargs->ssock;
    int              esock = *esargs->esock;
    HashMap         *hm = esargs->hm;
    KevueAllocator  *ma = esargs->ma;

#if !defined(SINGLE_THREADED_TCP_SERVER) && !defined(SINGLE_THREADED_UNIX_SERVER)
    pthread_barrier_wait(&start_barrier);
#endif

    ma->free(esargs, ma->ctx);
    // FIXME: adjust memory usage for arena no defaults
#if defined(USE_ARENA)
    KevueAllocator  arena_ma = kevue_allocator_from_arena_sizes(KEVUE_ARENA_RESERVE_SIZE_DEFAULT, KEVUE_ARENA_COMMIT_SIZE_DEFAULT);
    KevueAllocator *pool_ma = &arena_ma;
#else
    KevueAllocator *pool_ma = ma;
#endif
    ConnectionPool *pool = kevue__connection_pool_create(pool_ma);
    if (pool == NULL) {
        print_err(generate_timestamp(), "[%d] Creating connection pool failed", tid);
        close(server_sock);
        goto server_close;
    }
    int epfd = epoll_create1(0);
    if (epfd < 0) {
        print_err(generate_timestamp(), "[%d] Creating epoll file descriptor failed %s", tid, strerror(errno));
        close(server_sock);
        goto server_close;
    }
    struct epoll_event events[MAX_EVENTS] = { 0 };

    KevueConnection *sc = kevue__connection_pool_get(pool);
    if (sc == NULL) {
        close(epfd);
        close(server_sock);
        goto server_close;
    }
    sc->sock->fd = server_sock;
    if (kevue__epoll_add(epfd, sc->sock, EPOLLIN | EPOLLET) < 0) {
        print_err(generate_timestamp(), "[%d] Adding server socket to epoll failed: %s", tid, strerror(errno));
        close(epfd);
        close(server_sock);
        kevue__connection_pool_put(pool, sc);
        goto server_close;
    }
    KevueConnection *ec = kevue__connection_pool_get(pool);
    if (ec == NULL) {
        close(epfd);
        close(server_sock);
        kevue__connection_pool_put(pool, sc);
        goto server_close;
    }
    ec->sock->fd = esock;
    if (kevue__epoll_add(epfd, ec->sock, EPOLLIN | EPOLLET) < 0) {
        print_err(generate_timestamp(), "[%d] Adding event socket to epoll failed: %s", tid, strerror(errno));
        close(epfd);
        close(server_sock);
        kevue__connection_pool_put(pool, ec);
        kevue__connection_pool_put(pool, sc);
        goto server_close;
    }
    int  nready;
    bool closing = false;
    while (true) {
        // NOTE: memory leak when EPOLL_TIMEOUT occurs with pending connections
        nready = epoll_wait(epfd, events, MAX_EVENTS, EPOLL_TIMEOUT);
        if (nready < 0) {
            if (errno == EINTR) continue;
            print_err(generate_timestamp(), "[%d] Waiting for epoll failed: %s", tid, strerror(errno));
            close(epfd);
            close(server_sock);
            kevue__connection_pool_put(pool, ec);
            kevue__connection_pool_put(pool, sc);
            goto server_close;
        }
        if (closing && nready == 0) {
            close(epfd);
            goto server_close;
        }
        for (int i = 0; i < nready; i++) {
            if (events[i].events == 0)
                continue;
            Socket *sock = (Socket *)events[i].data.ptr;
            if (sock->fd == server_sock && !closing) {
                if (!(events[i].events & EPOLLIN)) {
                    print_info(generate_timestamp(), "[%d] Server is not ready to accept connections %d", tid, events[i].events);
                    continue;
                }
                while (true) {
                    SockAddr  client_addr;
                    socklen_t addr_len = sizeof(client_addr);
                    int       client_sock = accept(sock->fd, (struct sockaddr *)&client_addr, &addr_len);
                    if (client_sock < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            break;
                        }
                        print_err(generate_timestamp(), "[%d] Accept connection failed: %s", tid, strerror(errno));
                        break;
                    }
                    if (!kevue__connection_setup(pool, epfd, client_sock, client_addr)) {
                        break;
                    }
                }
            } else if (sock->fd == esock) {
                closing = true;
                if (kevue__epoll_del(epfd, sc->sock) < 0) {
                    print_err(generate_timestamp(), "[%d] Removing server socket from epoll failed: %s", tid, strerror(errno));
                }
                if (kevue__epoll_del(epfd, ec->sock) < 0) {
                    print_err(generate_timestamp(), "[%d] Removing client socket from epoll failed: %s", tid, strerror(errno));
                }
                close(server_sock);
                kevue__connection_pool_put(pool, ec);
                kevue__connection_pool_put(pool, sc);
            } else {
                kevue__dispatch_client_events(sock, events[i].events, hm, closing);
                kevue__connection_cleanup(pool, epfd, sock, events, i, nready);
            }
        }
    }
server_close:
    kevue__connection_pool_destroy(pool);
    print_debug(generate_timestamp(), "[%d] server closed", tid);
#if !defined(SINGLE_THREADED_TCP_SERVER) && !defined(SINGLE_THREADED_UNIX_SERVER)
    pthread_exit(NULL);
#endif
    return NULL;
}

static bool kevue__connection_setup(ConnectionPool *pool, int epfd, int sock, SockAddr addr)
{
    pid_t tid = gettid();
    if (kevue__setnonblocking(sock) < 0) {
        print_err(generate_timestamp(), "[%d] Set nonblockong failed: %s", tid, strerror(errno));
        close(sock);
        return false;
    }
    if (addr.ss_family != AF_UNIX) {
        int enable = 1;
        if (setsockopt(sock, SOL_SOCKET, SO_KEEPALIVE, (const u8 *)&enable, sizeof(enable)) < 0) {
            print_err(generate_timestamp(), "[%d] Setting SOL_SOCKET option for client failed: %s", tid, strerror(errno));
            close(sock);
            return false;
        }
        if (setsockopt(sock, IPPROTO_TCP, TCP_NODELAY, (const u8 *)&enable, sizeof(enable)) < 0) {
            print_err(generate_timestamp(), "[%d] Setting TCP_NODELAY option for client failed: %s", tid, strerror(errno));
            close(sock);
            return false;
        }
    }
    KevueConnection *c = kevue__connection_pool_get(pool);
    if (c == NULL) {
        print_err(generate_timestamp(), "[%d] Failed getting connection from pool", tid);
        close(sock);
        return false;
    }
    if (!kevue__connection_init(c, sock, addr)) {
        print_err(generate_timestamp(), "[%d] Connection initialization failed", tid);
        close(sock);
        kevue__connection_pool_put(pool, c);
        return false;
    }
    if (kevue__epoll_add(epfd, c->sock, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET) < 0) {
        print_err(generate_timestamp(), "[%d] Adding client socket to epoll failed: %s", tid, strerror(errno));
        kevue__connection_close(c);
        kevue__connection_pool_put(pool, c);
        return false;
    }
    print_info(generate_timestamp(), "[%d] New connection %s:%d", tid, c->addr->addr_str, c->addr->port);
    return true;
}

// TODO: split this mess into several functions
static void kevue__response_populate_from_hashmap(KevueConnection *c, KevueRequest *req, KevueResponse *resp, HashMap *hm, Buffer *hmbuf)
{
    resp->err_code = KEVUE_ERR_OK;
    resp->cmd = req->cmd;
    resp->cmd_len = req->cmd_len;
    u64  hm_len = 0;
    bool res = false;
    if (!c->handshake_done && resp->cmd != HELLO) {
        resp->err_code = KEVUE_ERR_HANDSHAKE;
        c->closed = true;
        return;
    }
    switch (resp->cmd) {
    case HELLO:
        if (c->handshake_done) {
            resp->err_code = KEVUE_ERR_HANDSHAKE;
            c->closed = true;
            return;
        }
        c->handshake_done = true;
        break;
    case GET:
        if (!hm->ops->kevue_hm_get(hm, req->key.ptr, req->key_len, hmbuf)) {
            resp->err_code = KEVUE_ERR_NOT_FOUND;
        } else {
            resp->val_len = (u16)hmbuf->size;
            resp->val = hmbuf;
        }
        break;
    case SET:
        if (!hm->ops->kevue_hm_put(hm, req->key.ptr, req->key_len, req->val.ptr, req->val_len)) {
            resp->err_code = KEVUE_ERR_OPERATION;
        }
        break;
    case DEL:
        if (!hm->ops->kevue_hm_del(hm, req->key.ptr, req->key_len)) {
            resp->err_code = KEVUE_ERR_NOT_FOUND;
        }
        break;
    case PING:
        if (req->key_len > 0) {
            resp->val_len = req->key_len;
            kevue_buffer_write(hmbuf, req->key.ptr, req->key_len);
        } else {
            resp->val_len = 4;
            kevue_buffer_write(hmbuf, "PONG", resp->val_len);
        }
        resp->val = hmbuf;
        break;
    case COUNT:
        hm_len = hm->ops->kevue_hm_len(hm);
        resp->val_len = sizeof(hm_len);
        kevue_buffer_write(hmbuf, &hm_len, resp->val_len);
        resp->val = hmbuf;
        break;
    case ITEMS:
        if (req->key_len > 0 && req->val_len > 0) {
            res = hm->ops->kevue_hm_items_offset(hm, hmbuf, req->key.num, req->val.num);
        } else if (req->key_len > 0) {
            res = hm->ops->kevue_hm_items_n(hm, hmbuf, req->key.num);
        } else {
            res = hm->ops->kevue_hm_items(hm, hmbuf);
        }
        if (!res) {
            resp->err_code = KEVUE_ERR_OPERATION;
        } else {
            resp->val_len = (u64)hmbuf->size;
            resp->val = hmbuf;
        }
        break;
    case KEYS:
        if (req->key_len > 0 && req->val_len > 0) {
            res = hm->ops->kevue_hm_keys_offset(hm, hmbuf, req->key.num, req->val.num);
        } else if (req->key_len > 0) {
            res = hm->ops->kevue_hm_keys_n(hm, hmbuf, req->key.num);
        } else {
            res = hm->ops->kevue_hm_keys(hm, hmbuf);
        }
        if (!res) {
            resp->err_code = KEVUE_ERR_OPERATION;
        } else {
            resp->val_len = (u64)hmbuf->size;
            resp->val = hmbuf;
        }
        if (!res) {
            resp->err_code = KEVUE_ERR_OPERATION;
        } else {
            resp->val_len = (u64)hmbuf->size;
            resp->val = hmbuf;
        }
        break;
    case VALUES:
        if (req->key_len > 0 && req->val_len > 0) {
            res = hm->ops->kevue_hm_values_offset(hm, hmbuf, req->key.num, req->val.num);
        } else if (req->key_len > 0) {
            res = hm->ops->kevue_hm_values_n(hm, hmbuf, req->key.num);
        } else {
            res = hm->ops->kevue_hm_values(hm, hmbuf);
        }
        if (!res) {
            resp->err_code = KEVUE_ERR_OPERATION;
        } else {
            resp->val_len = (u64)hmbuf->size;
            resp->val = hmbuf;
        }
        break;
    case KEVUE_CMD_MAX:
        UNREACHABLE("Possibly a bug in request serialization");
    default:
        UNREACHABLE("Possibly forgot to add new command to switch case");
    }
#ifdef TRACE
    kevue_response_print(resp);
#endif
}

static void kevue__dispatch_client_events(Socket *sock, u32 events, HashMap *hm, bool closing)
{
    pid_t            tid = gettid();
    KevueConnection *c = sock->c;
    if ((events & EPOLLHUP) || (events & EPOLLERR)) {
        c->closed = true;
    } else if (closing || (events & EPOLLRDHUP)) {
        if (shutdown(c->sock->fd, SHUT_WR) < 0) {
            if (errno != ENOTCONN)
                print_err(generate_timestamp(), "[%d] Shutting down failed: %s", tid, strerror(errno));
        }
        kevue__handle_read(c);
        c->closed = true;
    } else if (events & EPOLLIN) {
        if (!kevue__handle_read(c)) {
            if (shutdown(c->sock->fd, SHUT_WR) < 0) {
                if (errno != ENOTCONN)
                    print_err(generate_timestamp(), "[%d] Shutting down failed: %s", tid, strerror(errno));
            }
            c->closed = true;
        }
        KevueRequest  req = { 0 };
        KevueResponse resp = { 0 };
        KevueErr      err = kevue_request_deserialize(&req, c->rbuf);
        if (err == KEVUE_ERR_INCOMPLETE_READ) return;
        if (err == KEVUE_ERR_OK) {
#ifdef TRACE
            kevue_request_print(&req);
#endif
            kevue__response_populate_from_hashmap(c, &req, &resp, hm, c->hmbuf);
            kevue_response_serialize(&resp, c->wbuf);
            kevue_buffer_move_unread_bytes(c->rbuf);
            kevue_buffer_reset(c->hmbuf);
        } else {
            print_err(generate_timestamp(), "[%d] %s", tid, kevue_error_code_to_string[err]);
            resp.err_code = err;
            kevue_response_serialize(&resp, c->wbuf);
            c->closed = true;
        }
        if ((c->wbuf->size > 0 && !kevue__handle_write(c)) || c->closed) {
            if (shutdown(c->sock->fd, SHUT_WR) < 0) {
                if (errno != ENOTCONN)
                    print_err(generate_timestamp(), "[%d] Shutting down failed: %s", tid, strerror(errno));
            }
            c->closed = true;
        }
    } else if (events & EPOLLOUT) {
        // TODO: handle EPOLLOUT
        if (!kevue__handle_write(c)) {
            if (shutdown(c->sock->fd, SHUT_WR) < 0) {
                if (errno != ENOTCONN)
                    print_err(generate_timestamp(), "[%d] Shutting down failed: %s", tid, strerror(errno));
            }
            c->closed = true;
        }
    }
    return;
}

static bool kevue__handle_read_exactly(KevueConnection *c, u64 n)
{
    kevue_buffer_grow(c->rbuf, n);
    pid_t tid = gettid();
    while (c->rbuf->size < n) {
        i64 nr = read(c->sock->fd, c->rbuf->ptr + c->rbuf->size, n - c->rbuf->size);
        if (nr < 0) {
            if (errno == EWOULDBLOCK || errno == EAGAIN) break;
            if (errno == EINTR) continue;
            print_err(generate_timestamp(), "[%d] Reading message from %s:%d failed: %s", tid, c->addr->addr_str, c->addr->port, strerror(errno));
            return false;
        } else if (nr == 0) {
            print_debug(generate_timestamp(), "[%d] %s:%d:EOF", tid, c->addr->addr_str, c->addr->port);
            return false;
        } else {
            c->rbuf->size += (u64)nr;
            print_debug(generate_timestamp(), "[%d] Read %ld bytes from client %s:%d", tid, nr, c->addr->addr_str, c->addr->port);
        }
    }
    return true;
}

static bool kevue__handle_read(KevueConnection *c)
{
    pid_t tid = gettid();
    while (true) {
        if (c->rbuf->size >= c->rbuf->capacity) kevue_buffer_grow(c->rbuf, c->rbuf->capacity * 2);
        i64 nr = read(c->sock->fd, c->rbuf->ptr + c->rbuf->size, c->rbuf->capacity - c->rbuf->size);
        if (nr < 0) {
            if (errno == EWOULDBLOCK || errno == EAGAIN)
                break;
            if (errno == EINTR)
                continue;
            print_err(generate_timestamp(), "[%d] Reading message from %s:%d failed: %s", tid, c->addr->addr_str, c->addr->port, strerror(errno));
            return false;
        } else if (nr == 0) {
            print_debug(generate_timestamp(), "[%d] %s:%d:EOF", tid, c->addr->addr_str, c->addr->port);
            return false;
        } else {
            c->rbuf->size += (u64)nr;
            print_debug(generate_timestamp(), "[%d] Read %zu bytes from client %s:%d", tid, nr, c->addr->addr_str, c->addr->port);
        }
    }
    return true;
}

static bool kevue__handle_write(KevueConnection *c)
{
    pid_t tid = gettid();
    while (true) {
        i64 nw = write(c->sock->fd, c->wbuf->ptr + c->wbuf->offset, c->wbuf->size - c->wbuf->offset);
        if (nw < 0) {
            if (errno == EWOULDBLOCK || errno == EAGAIN) break;
            if (errno == EINTR) continue;
            print_err(generate_timestamp(), "[%d] Writing message -> %s:%d failed: %s", tid, c->addr->addr_str, c->addr->port, strerror(errno));
            return false;
        } else if (nw == 0) {
            break;
        } else {
            c->wbuf->offset += (u64)nw;
            print_debug(generate_timestamp(), "[%d] Written %ld bytes -> %s:%d", tid, nw, c->addr->addr_str, c->addr->port);
            if (c->wbuf->offset >= c->wbuf->size) {
                kevue_buffer_reset(c->wbuf);
                break;
            }
        }
    }
    return true;
}

static void kevue__connection_cleanup(ConnectionPool *pool, int epfd, Socket *sock, struct epoll_event *events, int idx, int nready)
{
    KevueConnection *c = sock->c;
    if (c->closed) {
        for (int i = idx + 1; i < nready; i++) {
            Socket *nsock = (Socket *)events[i].data.ptr;
            if (nsock->fd == c->sock->fd)
                return;
        }
        pid_t tid = gettid();
        if (kevue__epoll_del(epfd, c->sock) < 0) {
            print_err(generate_timestamp(), "[%d] Removing client socket from epoll failed: %s", tid, strerror(errno));
        }
        if (shutdown(c->sock->fd, SHUT_RDWR) < 0) {
            if (errno != ENOTCONN)
                print_err(generate_timestamp(), "[%d] Shutting down failed for %s:%d: %s", tid, c->addr->addr_str, c->addr->port, strerror(errno));
        }
        kevue__connection_close(c);
        kevue__connection_pool_put(pool, c);
    }
}

static int kevue__epoll_add(int epfd, Socket *sock, u32 events)
{
    struct epoll_event ev;
    ev.data.ptr = sock;
    ev.events = events;
    return epoll_ctl(epfd, EPOLL_CTL_ADD, sock->fd, &ev);
}

static int kevue__epoll_del(int epfd, Socket *sock)
{
    return epoll_ctl(epfd, EPOLL_CTL_DEL, sock->fd, NULL);
}

static bool kevue__connection_new(KevueAllocator *ma, KevueConnection *c, u64 id)
{
    if (c == NULL) return false;
    pid_t tid = gettid();
    memset(c, 0, sizeof(*c));
    c->sock = (Socket *)ma->malloc(sizeof(Socket), kevue_alignof(Socket), ma->ctx);
    if (c->sock == NULL) {
        print_err(generate_timestamp(), "[%d] Allocating memory for socket failed", tid);
        ma->free(c, ma->ctx);
        return NULL;
    }
    c->sock->c = c;
    c->sock->fd = -1;
    c->addr = (Address *)ma->malloc(sizeof(Address), kevue_alignof(Address), ma->ctx);
    if (c->addr == NULL) {
        print_err(generate_timestamp(), "[%d] Allocating memory for address failed", tid);
        ma->free(c->sock, ma->ctx);
        ma->free(c, ma->ctx);
        return NULL;
    }
    c->rbuf = kevue_buffer_create(ma, BUF_SIZE);
    if (c->rbuf == NULL) {
        print_err(generate_timestamp(), "[%d] Allocating memory for read buffer failed", tid);
        ma->free(c->addr, ma->ctx);
        ma->free(c->sock, ma->ctx);
        ma->free(c, ma->ctx);
        return NULL;
    }
    c->wbuf = kevue_buffer_create(ma, BUF_SIZE);
    if (c->wbuf == NULL) {
        print_err(generate_timestamp(), "[%d] Allocating memory for read buffer failed", tid);
        ma->free(c->rbuf, ma->ctx);
        ma->free(c->addr, ma->ctx);
        ma->free(c->sock, ma->ctx);
        ma->free(c, ma->ctx);
        return NULL;
    }
    c->hmbuf = kevue_buffer_create(ma, BUF_SIZE);
    if (c->hmbuf == NULL) {
        print_err(generate_timestamp(), "[%d] Allocating memory for hm buffer failed", tid);
        ma->free(c->rbuf, ma->ctx);
        ma->free(c->wbuf, ma->ctx);
        ma->free(c->addr, ma->ctx);
        ma->free(c->sock, ma->ctx);
        ma->free(c, ma->ctx);
        return NULL;
    }
    c->id = id;
    return c;
}

static bool kevue__connection_init(KevueConnection *c, int sock, SockAddr addr)
{
    pid_t tid = gettid();
    c->sock->fd = sock;
    if (c->sock->fd < 0) {
        print_err(generate_timestamp(), "[%d] Creating socket failed", tid);
        return false;
    }
    if (addr.ss_family != AF_UNIX) {
        inet_ntop2(&addr, c->addr->addr_str, (socklen_t)sizeof(c->addr->addr_str));
        c->addr->port = ntohs2(&addr);
        if (c->addr->port == 0) {
            print_err(generate_timestamp(), "[%d] Extracting port failed", tid);
            return false;
        }
    } else {
        struct ucred cred;
        socklen_t    len = sizeof(cred);
        if (getsockopt(sock, SOL_SOCKET, SO_PEERCRED, &cred, &len) < 0) {
            print_err(generate_timestamp(), "[%d] Getting creds failed", tid);
            return false;
        }
        snprintf((char *)c->addr->addr_str, sizeof(c->addr->addr_str), "unix:%d", cred.pid);
    }
    kevue_buffer_reset(c->rbuf);
    kevue_buffer_reset(c->wbuf);
    kevue_buffer_reset(c->hmbuf);
    c->closed = false;
    c->handshake_done = false;
    return true;
}

static void kevue__connection_close(KevueConnection *c)
{
    pid_t tid = gettid();
    if (c->sock->fd > 0) {
        print_info(generate_timestamp(), "[%d] Closing connection %s:%d", tid, c->addr->addr_str, c->addr->port);
        if (close(c->sock->fd) < 0) {
            print_err(generate_timestamp(), "[%d] Closing socket failed for %s:%d: %s", tid, c->addr->addr_str, c->addr->port, strerror(errno));
        } else {
            print_info(generate_timestamp(), "[%d] Connection to %s:%d closed", tid, c->addr->addr_str, c->addr->port);
        }
    }
}

static void kevue__connection_destroy(KevueAllocator *ma, KevueConnection *c)
{
    ma->free(c->addr, ma->ctx);
    ma->free(c->sock, ma->ctx);
    kevue_buffer_destroy(c->rbuf);
    kevue_buffer_destroy(c->wbuf);
    kevue_buffer_destroy(c->hmbuf);
}

static void kevue__signal_handler(int sig)
{
    if (!shutting_down) {
        shutting_down = true;
        signal(sig, SIG_DFL);
    } else {
        exit(1);
    }
}

static int kevue__create_server_sock(u8 *host, u8 *port, u64 recv_buf_size, u64 send_buf_size, bool check)
{
    struct addrinfo hints, *servinfo, *p;
    int             server_sock;
    int             rv;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    errno = 0;
    if ((rv = getaddrinfo((const char *)host, (const char *)port, &hints, &servinfo)) < 0) {
        print_err(generate_timestamp(), "getaddrinfo failed: %s", gai_strerror(rv));
        return -1;
    }
    for (p = servinfo; p != NULL; p = p->ai_next) {
        if ((server_sock = socket(p->ai_family, p->ai_socktype | SOCK_NONBLOCK, p->ai_protocol)) < 0) {
            print_err(generate_timestamp(), "Creating socket failed: %s", strerror(errno));
            continue;
        }
        int enable = 1;
        if (setsockopt(server_sock, IPPROTO_TCP, TCP_DEFER_ACCEPT, (const u8 *)&enable, sizeof(enable)) < 0) {
            print_err(generate_timestamp(), "Setting TCP_DEFER_ACCEPT option failed: %s", strerror(errno));
            close(server_sock);
            freeaddrinfo(servinfo);
            return -1;
        }
        if (setsockopt(server_sock, SOL_SOCKET, SO_REUSEADDR, (const u8 *)&enable, sizeof(enable)) < 0) {
            print_err(generate_timestamp(), "Setting SO_REUSEADDR option failed: %s", strerror(errno));
            close(server_sock);
            freeaddrinfo(servinfo);
            return -1;
        }
        if (!check) {
            if (setsockopt(server_sock, SOL_SOCKET, SO_REUSEPORT, (const u8 *)&enable, sizeof(enable)) < 0) {
                print_err(generate_timestamp(), "Setting SO_REUSEPORT option failed: %s", strerror(errno));
                close(server_sock);
                freeaddrinfo(servinfo);
                return -1;
            }
        }
        if (setsockopt(server_sock, SOL_SOCKET, SO_SNDBUF, &send_buf_size, sizeof(send_buf_size)) < 0) {
            print_err(generate_timestamp(), "Setting SO_SNDBUF option failed: %s", strerror(errno));
            close(server_sock);
            freeaddrinfo(servinfo);
            return -1;
        }
        if (setsockopt(server_sock, SOL_SOCKET, SO_RCVBUF, &recv_buf_size, sizeof(recv_buf_size)) < 0) {
            print_err(generate_timestamp(), "Setting SO_RCVBUF option failed: %s", strerror(errno));
            close(server_sock);
            freeaddrinfo(servinfo);
            return -1;
        }
        if (bind(server_sock, p->ai_addr, p->ai_addrlen) < 0) {
            print_err(generate_timestamp(), "Binding to address failed: %s", strerror(errno));
            close(server_sock);
            continue;
        }
        break;
    }
    if (p == NULL) {
        print_err(generate_timestamp(), "Failed creating socket");
        close(server_sock);
        freeaddrinfo(servinfo);
        return -1;
    }
    freeaddrinfo(servinfo);
    if (listen(server_sock, MAX_CONNECTIONS) < 0) {
        print_err(generate_timestamp(), "Listening on address failed: %s", strerror(errno));
        close(server_sock);
        return -1;
    }
    if (!check) print_info(generate_timestamp(), "[PID: %d] kevue TCP server listening on %s:%s", getpid(), host, port);
    return server_sock;
}

static int kevue__create_server_unix_sock(u8 *path, u64 recv_buf_size, u64 send_buf_size)
{
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, (const char *)path, sizeof(addr.sun_path) - 1);

    int server_sock;
    errno = 0;
    if ((server_sock = socket(addr.sun_family, SOCK_STREAM | SOCK_NONBLOCK, 0)) < 0) {
        print_err(generate_timestamp(), "Creating socket failed: %s", strerror(errno));
        return -1;
    }
    if (setsockopt(server_sock, SOL_SOCKET, SO_SNDBUF, &send_buf_size, sizeof(send_buf_size)) < 0) {
        print_err(generate_timestamp(), "Setting SO_SNDBUF option failed: %s", strerror(errno));
        close(server_sock);
        return -1;
    }
    if (setsockopt(server_sock, SOL_SOCKET, SO_RCVBUF, &recv_buf_size, sizeof(recv_buf_size)) < 0) {
        print_err(generate_timestamp(), "Setting SO_RCVBUF option failed: %s", strerror(errno));
        close(server_sock);
        return -1;
    }
    unsigned long len = offsetof(struct sockaddr_un, sun_path) + strlen(addr.sun_path) + 1;
    if (bind(server_sock, (struct sockaddr *)&addr, (socklen_t)len) < 0) {
        if (errno == EADDRINUSE) {
            int check;
            if ((check = socket(AF_UNIX, SOCK_STREAM, 0)) < 0) {
                print_err(generate_timestamp(), "Creating check socket failed: %s", strerror(errno));
                close(server_sock);
            }
            // Check if another server is already running
            if (connect(check, (struct sockaddr *)&addr, (socklen_t)len) == 0) {
                close(server_sock);
                close(check);
                return -1;
            }
            close(check);
            if (unlink(addr.sun_path) < 0) {
                print_err(generate_timestamp(), "Removing unix socket failed: %s", strerror(errno));
                close(server_sock);
                return -1;
            }
            if (bind(server_sock, (struct sockaddr *)&addr, (socklen_t)len) < 0) {
                print_err(generate_timestamp(), "Binding to address failed: %s", strerror(errno));
                close(server_sock);
                return -1;
            }
        } else {
            print_err(generate_timestamp(), "Binding to address failed: %s", strerror(errno));
            close(server_sock);
            return -1;
        }
    }
    if (listen(server_sock, MAX_CONNECTIONS) < 0) {
        print_err(generate_timestamp(), "Listening on address failed: %s", strerror(errno));
        close(server_sock);
        return -1;
    }
    print_info(generate_timestamp(), "[PID: %d] kevue UNIX server listening on %s", getpid(), addr.sun_path);
    return server_sock;
}

static void kevue__usage(FILE *stream)
{
    kevue__info(stream);
    fprintf(stream, "Usage: kevue-server [OPTIONS]\n");
    fprintf(stream, "OPTIONS:\n");
    flag_print_options(stream);
    fprintf(stream, "\nCompiled with:\n");
#if defined(SINGLE_THREADED_TCP_SERVER)
    fprintf(stream, "SINGLE_THREADED_TCP_SERVER\n");
#endif
#if defined(SINGLE_THREADED_UNIX_SERVER)
    fprintf(stream, "SINGLE_THREADED_UNIX_SERVER\n");
#endif
#if defined(KEVUE_TCP_SERVER_WORKERS)
    fprintf(stream, "KEVUE_TCP_SERVER_WORKERS=%d\n", KEVUE_TCP_SERVER_WORKERS);
#endif
#if defined(KEVUE_UNIX_SERVER_WORKERS)
    fprintf(stream, "KEVUE_UNIX_SERVER_WORKERS=%d\n", KEVUE_UNIX_SERVER_WORKERS);
#endif
#if defined(__HASHMAP_SINGLE_THREADED)
    fprintf(stream, "__HASHMAP_SINGLE_THREADED\n");
#endif
#if defined(__HASHMAP_DETERMINISTIC)
    fprintf(stream, "__HASHMAP_DETERMINISTIC\n");
#endif
#if defined(KEVUE_CONNECTION_POOL_CHUNK_SIZE)
    fprintf(stream, "KEVUE_CONNECTION_POOL_CHUNK_SIZE=%u\n", KEVUE_CONNECTION_POOL_CHUNK_SIZE);
#endif
#if defined(USE_TCMALLOC)
    fprintf(stream, "USE_TCMALLOC\n");
#endif
#if defined(USE_JEMALLOC)
    fprintf(stream, "USE_JEMALLOC\n");
#endif
#if defined(USE_MIMALLOC)
    fprintf(stream, "USE_MIMALLOC\n");
#endif
#if defined(USE_ARENA)
    fprintf(stream, "USE_ARENA\n");
#endif
}

static void kevue__info(FILE *stream)
{
    printf(" _                            \n"
           "| |  _ ____ _   _ _   _  ____ \n"
           "| | / ) _  ) | | | | | |/ _  )\n"
           "| |< ( (/ / \\ V /| |_| ( (/ / \n"
           "|_| \\_)____) \\_/  \\____|\\____)\n");
    fprintf(stream, "kevue-server v%s (built for %s %s)\n", VERSION, OS, ARCH);
    fprintf(stream, "GitHub: https://github.com/shadowy-pycoder/kevue\n\n");
}

KevueServer *kevue_server_create(KevueAllocator *ma, KevueServerConfig *conf)
{
    if (conf->host == NULL || conf->host[0] == '\0') conf->host = (u8 *)KEVUE_HOST;
    if (conf->port == NULL || conf->port[0] == '\0') conf->port = (u8 *)KEVUE_PORT;
    if (conf->unix_path == NULL || conf->unix_path[0] == '\0') conf->unix_path = (u8 *)KEVUE_UNIX_SOCK_PATH;
    if (conf->recv_buf_size == 0) conf->recv_buf_size = RECV_BUF_SIZE;
    if (conf->send_buf_size == 0) conf->send_buf_size = SEND_BUF_SIZE;
    if (conf->workers <= 0 || conf->workers > KEVUE_MAX_SERVER_WORKERS) conf->workers = KEVUE_TCP_SERVER_WORKERS;
    if (!is_valid_ip(conf->host)) {
        print_err(generate_timestamp(), "Server host is not a valid IP address");
        return NULL;
    }
    if (!is_valid_port(conf->port)) {
        print_err(generate_timestamp(), "Server port is not valid number");
        return NULL;
    }
    int server_sock;
    if ((server_sock = kevue__create_server_sock(conf->host, conf->port, conf->recv_buf_size, conf->send_buf_size, true)) < 0) {
        return NULL;
    }
    close(server_sock);
    KevueServer *ks = (KevueServer *)ma->malloc(sizeof(*ks), kevue_alignof(KevueServer), ma->ctx);
    if (ks == NULL) return NULL;
    memset(ks, 0, sizeof(*ks));
    ks->host = conf->host;
    ks->port = conf->port;
    ks->unix_path = conf->unix_path;
#if !defined(SINGLE_THREADED_TCP_SERVER) && !defined(SINGLE_THREADED_UNIX_SERVER)
    ks->tcp_workers = conf->workers;
    ks->unix_workers = KEVUE_UNIX_SERVER_WORKERS;
#else
    ks->tcp_workers = KEVUE_TCP_SERVER_WORKERS;
    ks->unix_workers = KEVUE_UNIX_SERVER_WORKERS;
#endif
    ks->efd = eventfd(0, EFD_NONBLOCK);
    if (ks->efd < 0) {
        print_err(generate_timestamp(), "Creating eventfd failed: %s", strerror(errno));
        ma->free(ks, ma->ctx);
        return NULL;
    }
    kevue__info(stdout);
    int server_workers = ks->tcp_workers + ks->unix_workers;
    // create unix server
    ks->fds = (int *)ma->malloc(sizeof(*ks->fds) * (size_t)server_workers, kevue_alignof(int), ma->ctx);
    if (ks->fds == NULL) {
        close(ks->efd);
        ma->free(ks->fds, ma->ctx);
        ma->free(ks, ma->ctx);
    }
    ks->threads = (pthread_t *)ma->malloc(sizeof(*ks->threads) * (size_t)server_workers, kevue_alignof(pthread_t), ma->ctx);
    if (ks->threads == NULL) {
        close(ks->efd);
        ma->free(ks->fds, ma->ctx);
        ma->free(ks, ma->ctx);
    }
    int i = 0;
    for (; i < ks->unix_workers; i++) {
        ks->fds[i] = kevue__create_server_unix_sock(conf->unix_path, conf->recv_buf_size, conf->send_buf_size);
        if (ks->fds[i] < 0) {
            close(ks->efd);
            ma->free(ks->fds, ma->ctx);
            ma->free(ks, ma->ctx);
            return NULL;
        }
    }
    // creating tcp servers
    for (; i < server_workers; i++) {
        ks->fds[i] = kevue__create_server_sock(conf->host, conf->port, conf->recv_buf_size, conf->send_buf_size, false);
        if (ks->fds[i] < 0) {
            close(ks->efd);
            ma->free(ks->fds, ma->ctx);
            ma->free(ks->threads, ma->ctx);
            ma->free(ks, ma->ctx);
            return NULL;
        }
    }
    HashMap *hm = kevue_hm_threaded_create(ma);
    if (hm == NULL) {
        close(ks->efd);
        ma->free(ks->fds, ma->ctx);
        ma->free(ks->threads, ma->ctx);
        ma->free(ks, ma->ctx);
        return NULL;
    }
    ks->hm = hm;
#ifndef __HASHMAP_DETERMINISTIC
    u64 seed;
    if (!random_u64(&seed)) {
        print_err(generate_timestamp(), "Generating random seed failed: %s", strerror(errno));
        kevue_server_destroy(ks);
        return NULL;
    }
    ks->hm->ops->kevue_hm_seed(ks->hm, seed);
#endif
    struct sigaction new_action;
    new_action.sa_handler = kevue__signal_handler;
    sigemptyset(&new_action.sa_mask);
    new_action.sa_flags = 0;
    sigaction(SIGINT, &new_action, NULL);
    sigaction(SIGTERM, &new_action, NULL);
    sigaction(SIGHUP, &new_action, NULL);
    signal(SIGPIPE, SIG_IGN);
    ks->ma = ma;
    return ks;
}

void kevue_server_start(KevueServer *ks)
{
    int server_workers = ks->tcp_workers + ks->unix_workers;
    if (server_workers > 1) {
        pthread_barrier_init(&start_barrier, NULL, (unsigned int)server_workers + 1);
        for (int i = 0; i < server_workers; i++) {
            EpollServerArgs *esargs = (EpollServerArgs *)ks->ma->malloc(sizeof(*esargs), kevue_alignof(EpollServerArgs), ks->ma->ctx);
            esargs->ssock = &ks->fds[i];
            esargs->esock = &ks->efd;
            esargs->hm = ks->hm;
            esargs->ma = ks->ma;
            pthread_create(&ks->threads[i], NULL, kevue__handle_server_epoll, esargs);
        }
        pthread_barrier_wait(&start_barrier);
    } else {
        EpollServerArgs *esargs = (EpollServerArgs *)ks->ma->malloc(sizeof(*esargs), kevue_alignof(EpollServerArgs), ks->ma->ctx);
        esargs->ssock = &ks->fds[0];
        esargs->esock = &ks->efd;
        esargs->hm = ks->hm;
        esargs->ma = ks->ma;
        kevue__handle_server_epoll(esargs);
    }
    while (!shutting_down)
        pause();
    if (ks->unix_workers > 0)
        print_info(generate_timestamp(), "Shutting down UNIX server on %s... Please wait", ks->unix_path);
    if (ks->tcp_workers > 0)
        print_info(generate_timestamp(), "Shutting down %d TCP servers on %s:%s... Please wait", ks->tcp_workers, ks->host, ks->port);
    u64 one = 1;
    if (write(ks->efd, &one, sizeof(one)) < 0) {
        print_err(generate_timestamp(), "Writing to eventfd failed: %s", strerror(errno));
        exit(EXIT_FAILURE);
    }
    if (server_workers > 1) {
        for (int i = 0; i < server_workers; i++) {
            pthread_join(ks->threads[i], NULL);
        }
        pthread_barrier_destroy(&start_barrier);
    }
    if (ks->unix_workers > 0)
        print_info(generate_timestamp(), "UNIX server on %s gracefully shut down", ks->unix_path);
    if (ks->tcp_workers > 0)
        print_info(generate_timestamp(), "%d TCP servers on %s:%s gracefully shut down", ks->tcp_workers, ks->host, ks->port);
}

void kevue_server_destroy(KevueServer *ks)
{
    close(ks->efd);
    ks->hm->ops->kevue_hm_destroy(ks->hm);
    ks->ma->free(ks->fds, ks->ma->ctx);
    ks->ma->free(ks->threads, ks->ma->ctx);
    ks->ma->free(ks, ks->ma->ctx);
}

int main(int argc, char **argv)
{
    KevueServerConfig conf = { 0 };

    bool *help = flag_bool("help", false, "Print this help message and exit");
#if !defined(SINGLE_THREADED_UNIX_SERVER)
    flag_str_var((char **)&conf.host, "host", KEVUE_HOST, "Server host");
    flag_str_var((char **)&conf.port, "port", KEVUE_PORT, "Server port");
#endif
#if !defined(SINGLE_THREADED_TCP_SERVER)
    flag_str_var((char **)&conf.unix_path, "unix", KEVUE_UNIX_SOCK_PATH, "UNIX socket path");
#endif
    flag_size_var(&conf.recv_buf_size, "recvb", RECV_BUF_SIZE, "Receive buffer size");
    flag_size_var(&conf.send_buf_size, "sendb", SEND_BUF_SIZE, "Send buffer size");
#if !defined(SINGLE_THREADED_TCP_SERVER) && !defined(SINGLE_THREADED_UNIX_SERVER)
    u64 *workers = flag_uint64("workers", KEVUE_TCP_SERVER_WORKERS, "TCP server workers");
#endif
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
#if !defined(SINGLE_THREADED_TCP_SERVER) && !defined(SINGLE_THREADED_UNIX_SERVER)
    conf.workers = *(int *)workers;
#endif
#if defined(USE_ARENA)
    KevueAllocator  arena_ma = kevue_allocator_from_arena_sizes(KEVUE_ARENA_RESERVE_SIZE_DEFAULT, KEVUE_ARENA_COMMIT_SIZE_DEFAULT);
    KevueAllocator *ma = &arena_ma;
#else
    KevueAllocator *ma = kevue_allocator();
#endif
    KevueServer *ks = kevue_server_create(ma, &conf);
    if (ks == NULL) exit(EXIT_FAILURE);
    kevue_server_start(ks);
    kevue_server_destroy(ks);
    return 0;
}
