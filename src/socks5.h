/**
 * Copyright (c) 2020 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifndef JUICE_SOCKS5_H
#define JUICE_SOCKS5_H

#include "udp.h"
#include "timestamp.h"
#include "transport_event.h"

typedef struct socks5 socks5_t;
typedef struct socks5_tcp socks5_tcp_t;

socks5_t *socks5_create(const char *host, uint16_t port, const char *username,
                        const char *password, bool proxy_hostnames);
void socks5_destroy(socks5_t *proxy);
int socks5_open(socks5_t *proxy);
int socks5_open_status(const socks5_t *proxy);
timestamp_t socks5_open_deadline(const socks5_t *proxy);
int socks5_event_prepare(socks5_t *proxy, transport_event_t *event);
int socks5_event_process(socks5_t *proxy, socket_t udp_sock, const transport_event_t *event);
socks5_tcp_t *socks5_tcp_start(socks5_t *proxy, const addr_record_t *dst,
                               const char *hostname, uint16_t port, socket_t *sock);
unsigned int socks5_tcp_events(const socks5_tcp_t *session);
timestamp_t socks5_tcp_deadline(const socks5_tcp_t *session);
int socks5_tcp_process(socks5_tcp_t *session, socket_t sock, unsigned int events);
void socks5_tcp_destroy(socks5_tcp_t *session);
void socks5_close(socks5_t *proxy);
bool socks5_proxy_hostnames(const socks5_t *proxy);
int socks5_get_server(socks5_t *proxy, addr_record_t *server);
int socks5_send(socks5_t *proxy, socket_t udp_sock, const addr_record_t *dst, const char *data, size_t size);
int socks5_send_domain(socks5_t *proxy, socket_t udp_sock, const char *host, uint16_t port, const char *data, size_t size);
int socks5_encode_domain(const char *host, uint16_t port, unsigned char *buffer, size_t size);
int socks5_recv(socks5_t *proxy, socket_t udp_sock, char *buffer, size_t size, addr_record_t *src);
int socks5_encode_address(const addr_record_t *record, unsigned char *buffer, size_t size);
int socks5_decode_address(const unsigned char *buffer, size_t size, addr_record_t *record);

#endif
