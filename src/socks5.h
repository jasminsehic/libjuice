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

typedef struct socks5 {
	char host[256];
	char username[256];
	char password[256];
	uint16_t port;
	bool proxy_hostnames;
	socket_t control_sock;
	socket_t udp_sock;
	addr_record_t relay;
	addr_record_t server;
} socks5_t;

typedef enum socks5_tcp_phase {
	SOCKS5_TCP_CONNECTING, SOCKS5_TCP_GREETING_WRITE, SOCKS5_TCP_GREETING_READ,
	SOCKS5_TCP_AUTH_WRITE, SOCKS5_TCP_AUTH_READ, SOCKS5_TCP_CONNECT_WRITE,
	SOCKS5_TCP_CONNECT_READ, SOCKS5_TCP_CONNECTED, SOCKS5_TCP_FAILED
} socks5_tcp_phase_t;

typedef struct socks5_tcp_state {
	socks5_tcp_phase_t phase;
	unsigned char buffer[520];
	size_t length, offset, expected;
	timestamp_t deadline;
} socks5_tcp_state_t;

int socks5_open(socks5_t *proxy, const udp_socket_config_t *config);
int socks5_poll_prepare(socks5_t *proxy, struct pollfd *pfd);
int socks5_poll_process(socks5_t *proxy, const struct pollfd *pfd);
int socks5_tcp_start(socks5_t *proxy, const addr_record_t *dst, socket_t *sock,
                     socks5_tcp_state_t *state);
short socks5_tcp_events(const socks5_tcp_state_t *state);
int socks5_tcp_process(socks5_t *proxy, socket_t sock, const addr_record_t *dst,
                       socks5_tcp_state_t *state, short events);
void socks5_close(socks5_t *proxy);
socket_t socks5_udp_socket(socks5_t *proxy);
bool socks5_proxy_hostnames(socks5_t *proxy);
int socks5_get_server(socks5_t *proxy, addr_record_t *server);
int socks5_send(socks5_t *proxy, const addr_record_t *dst, const char *data, size_t size);
int socks5_send_domain(socks5_t *proxy, const char *host, uint16_t port, const char *data, size_t size);
int socks5_encode_domain(const char *host, uint16_t port, unsigned char *buffer, size_t size);
int socks5_recv(socks5_t *proxy, char *buffer, size_t size, addr_record_t *src);
int socks5_encode_address(const addr_record_t *record, unsigned char *buffer, size_t size);
int socks5_decode_address(const unsigned char *buffer, size_t size, addr_record_t *record);

#endif
