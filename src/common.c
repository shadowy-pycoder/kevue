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
 * @file common.c
 * @brief Helper functions implementation.
 */
#include <arpa/inet.h>
#include <sys/socket.h>

#define SP_BUFFER_IMPLEMENTATION
#define SP_UTILS_IMPLEMENTATION
#include <common.h>

// https://beej.us/guide/bgnet/html/split/slightly-advanced-techniques.html#poll
const u8 *inet_ntop2(void *addr, u8 *buf, u64 size)
{
    struct sockaddr_storage *sas = addr;
    struct sockaddr_in      *sa4;
    struct sockaddr_in6     *sa6;
    void                    *src;

    switch (sas->ss_family) {
    case AF_INET:
        sa4 = addr;
        src = &(sa4->sin_addr);
        break;
    case AF_INET6:
        sa6 = addr;
        src = &(sa6->sin6_addr);
        break;
    default:
        return NULL;
    }
    return (const u8 *)inet_ntop(sas->ss_family, src, (char *)buf, (socklen_t)size);
}

u16 ntohs2(void *addr)
{
    struct sockaddr_storage *sas = addr;
    struct sockaddr_in      *sa4;
    struct sockaddr_in6     *sa6;

    u16 port = 0;
    switch (sas->ss_family) {
    case AF_INET:
        sa4 = addr;
        port = sa4->sin_port;
        break;
    case AF_INET6:
        sa6 = addr;
        port = sa6->sin6_port;
        break;
    default:
        return 0;
    }
    return ntohs(port);
}
