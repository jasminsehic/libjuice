/**
 * Copyright (c) 2022 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifndef JUICE_CONN_POLL_H
#define JUICE_CONN_POLL_H

#include "addr.h"
#include "conn.h"
#include "thread.h"
#include "timestamp.h"

#include <stdbool.h>
#include <stdint.h>

int conn_poll_registry_init(conn_registry_t *registry, udp_socket_config_t *config);
void conn_poll_registry_cleanup(conn_registry_t *registry);

int conn_poll_init(juice_agent_t *agent, conn_registry_t *registry, udp_socket_config_t *config);
void conn_poll_cleanup(juice_agent_t *agent);
void conn_poll_lock(juice_agent_t *agent);
void conn_poll_unlock(juice_agent_t *agent);
int conn_poll_interrupt(juice_agent_t *agent);
int conn_poll_send(juice_agent_t *agent, const addr_record_t *dst, const char *data, size_t size,
                        int ds);
int conn_poll_send_domain(juice_agent_t *agent, const char *host, uint16_t port,
                          const char *data, size_t size, int ds);
void conn_poll_tcp_connect(juice_agent_t *agent, const addr_record_t *dst,
                           const char *hostname, uint16_t port);
int conn_poll_get_addrs(juice_agent_t *agent, addr_record_t *records, size_t size);
int conn_poll_proxy_set(juice_agent_t *agent, const juice_socks5_proxy_t *config);
void conn_poll_proxy_destroy(juice_agent_t *agent);
bool conn_poll_proxy_enabled(const juice_agent_t *agent);
bool conn_poll_proxy_hostnames(const juice_agent_t *agent);
int conn_poll_proxy_open(juice_agent_t *agent, const udp_socket_config_t *config);
int conn_poll_proxy_ready(const juice_agent_t *agent);
void conn_poll_proxy_close(juice_agent_t *agent);
int conn_poll_proxy_get_server(juice_agent_t *agent, addr_record_t *server);

#endif
