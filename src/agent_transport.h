/**
 * Copyright (c) 2020 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifndef JUICE_AGENT_TRANSPORT_H
#define JUICE_AGENT_TRANSPORT_H

#include "agent.h"

#include <stdbool.h>
#include <stddef.h>
#include "socket.h"
#include "timestamp.h"
#include "udp.h"

int agent_transport_set_proxy(juice_agent_t *agent, const juice_socks5_proxy_t *config);
void agent_transport_destroy(juice_agent_t *agent);
bool agent_transport_enabled(const juice_agent_t *agent);
bool agent_transport_resolve_hostnames_enabled(const juice_agent_t *agent);
int agent_transport_open(juice_agent_t *agent, const udp_socket_config_t *config);
int agent_transport_ready(const juice_agent_t *agent);
void agent_transport_close(juice_agent_t *agent);
int agent_transport_get_server(juice_agent_t *agent, addr_record_t *server);
socket_t agent_transport_udp_socket(juice_agent_t *agent, socket_t direct_socket);
int agent_transport_poll_prepare(juice_agent_t *agent, struct pollfd *pfd);
int agent_transport_poll_process(juice_agent_t *agent, const struct pollfd *pfd);
timestamp_t agent_transport_deadline(const juice_agent_t *agent);
int agent_transport_send(juice_agent_t *agent, socket_t direct_socket,
                         const addr_record_t *dst, const char *data, size_t size);
int agent_transport_send_domain(juice_agent_t *agent, const char *host, uint16_t port,
                                const char *data, size_t size);
int agent_transport_recv(juice_agent_t *agent, socket_t direct_socket, char *buffer,
                         size_t size, addr_record_t *src);
void *agent_transport_tcp_start(juice_agent_t *agent, const addr_record_t *dst,
                                const char *hostname, uint16_t port, socket_t *sock);
bool agent_transport_tcp_is_proxy(const void *session);
short agent_transport_tcp_events(const void *session);
timestamp_t agent_transport_tcp_deadline(const void *session);
int agent_transport_tcp_process(void *session, socket_t sock, short events);
void agent_transport_tcp_destroy(void *session);

bool agent_transport_has_nonnumeric_server_hostnames(const juice_config_t *config);
int agent_transport_resolve_server(juice_agent_t *agent, const char *host, const char *service,
                               addr_record_t *records, size_t count);
bool agent_transport_pin_server(juice_agent_t *agent, agent_stun_entry_t *entry,
                            const addr_record_t *src, const addr_record_t *relayed);
bool agent_transport_pin_candidate(juice_agent_t *agent, agent_stun_entry_t *entry,
                               const addr_record_t *src);

#endif
