/**
 * Copyright (c) 2020 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "agent_transport.h"
#include "ice.h"
#include "socks5.h"
#include "tcp.h"
#include "udp.h"

#include <poll.h>

#include <string.h>


int agent_transport_set_proxy(juice_agent_t *agent, const juice_socks5_proxy_t *config) {
	socks5_t *proxy = socks5_create(config->host, config->port, config->username,
	                                config->password, config->proxy_hostnames);
	if (!proxy)
		return JUICE_ERR_FAILED;
	if (agent->conn_transport)
		socks5_destroy((socks5_t *)agent->conn_transport);
	agent->conn_transport = proxy;
	return JUICE_ERR_SUCCESS;
}

void agent_transport_destroy(juice_agent_t *agent) {
	if (!agent->conn_transport)
		return;
	socks5_destroy((socks5_t *)agent->conn_transport);
	agent->conn_transport = NULL;
}

bool agent_transport_enabled(const juice_agent_t *agent) {
	return agent->conn_transport != NULL;
}

bool agent_transport_resolve_hostnames_enabled(const juice_agent_t *agent) {
	return agent_transport_enabled(agent) &&
	       socks5_proxy_hostnames((socks5_t *)agent->conn_transport);
}

int agent_transport_open(juice_agent_t *agent, const udp_socket_config_t *config) {
	return agent_transport_enabled(agent) ?
	       socks5_open((socks5_t *)agent->conn_transport, config) : 0;
}

int agent_transport_ready(const juice_agent_t *agent) {
	return agent_transport_enabled(agent) ?
	       socks5_open_status((socks5_t *)agent->conn_transport) : 1;
}

void agent_transport_close(juice_agent_t *agent) {
	if (agent_transport_enabled(agent))
		socks5_close((socks5_t *)agent->conn_transport);
}

int agent_transport_get_server(juice_agent_t *agent, addr_record_t *server) {
	return agent_transport_enabled(agent) ?
	       socks5_get_server((socks5_t *)agent->conn_transport, server) : -1;
}

socket_t agent_transport_udp_socket(juice_agent_t *agent, socket_t direct_socket) {
	return agent_transport_enabled(agent) ?
	       socks5_udp_socket((socks5_t *)agent->conn_transport) : direct_socket;
}

int agent_transport_poll_prepare(juice_agent_t *agent, struct pollfd *pfd) {
	return agent_transport_enabled(agent) ?
	       socks5_poll_prepare((socks5_t *)agent->conn_transport, pfd) : 0;
}

int agent_transport_poll_process(juice_agent_t *agent, const struct pollfd *pfd) {
	return agent_transport_enabled(agent) ?
	       socks5_poll_process((socks5_t *)agent->conn_transport, pfd) : 0;
}

timestamp_t agent_transport_deadline(const juice_agent_t *agent) {
	return agent_transport_enabled(agent) ?
	       socks5_open_deadline((socks5_t *)agent->conn_transport) : 0;
}

int agent_transport_send(juice_agent_t *agent, socket_t direct_socket,
                         const addr_record_t *dst, const char *data, size_t size) {
	if (agent_transport_enabled(agent))
		return socks5_send((socks5_t *)agent->conn_transport, dst, data, size);
	int ret = udp_sendto(direct_socket, data, size, dst);
	return ret < 0 ? -sockerrno : ret;
}

int agent_transport_send_domain(juice_agent_t *agent, const char *host, uint16_t port,
                                const char *data, size_t size) {
	if (!agent_transport_enabled(agent))
		return -1;
	return socks5_send_domain((socks5_t *)agent->conn_transport, host, port, data, size);
}

int agent_transport_recv(juice_agent_t *agent, socket_t direct_socket, char *buffer,
                         size_t size, addr_record_t *src) {
	if (agent_transport_enabled(agent))
		return socks5_recv((socks5_t *)agent->conn_transport, buffer, size, src);
	int len;
	do {
		len = udp_recvfrom(direct_socket, buffer, size, src);
	} while (len == 0);
	if (len < 0)
		return -sockerrno;
	addr_unmap_inet6_v4mapped((struct sockaddr *)&src->addr, &src->len);
	return len;
}

void *agent_transport_tcp_start(juice_agent_t *agent, const addr_record_t *dst,
                                const char *hostname, uint16_t port, socket_t *sock) {
	if (agent_transport_enabled(agent))
		return socks5_tcp_start((socks5_t *)agent->conn_transport, dst, hostname, port, sock);
	*sock = tcp_create_socket(dst);
	return NULL;
}

bool agent_transport_tcp_is_proxy(const void *session) {
	return session != NULL;
}

short agent_transport_tcp_events(const void *session) {
	return session ? socks5_tcp_events((const socks5_tcp_t *)session) : POLLOUT;
}

timestamp_t agent_transport_tcp_deadline(const void *session) {
	return session ? socks5_tcp_deadline((const socks5_tcp_t *)session) : 0;
}

int agent_transport_tcp_process(void *session, socket_t sock, short events) {
	return session ? socks5_tcp_process((socks5_tcp_t *)session, sock, events) : -1;
}

void agent_transport_tcp_destroy(void *session) {
	if (session)
		socks5_tcp_destroy((socks5_tcp_t *)session);
}

bool agent_transport_has_nonnumeric_server_hostnames(const juice_config_t *config) {
	if (config->stun_server_host && !addr_is_numeric_hostname(config->stun_server_host))
		return true;

	for (int i = 0; i < config->turn_servers_count; ++i) {
		const juice_turn_server_t *turn_server = config->turn_servers + i;
		if (turn_server->host && !addr_is_numeric_hostname(turn_server->host))
			return true;
	}

	return false;
}

int agent_transport_resolve_server(juice_agent_t *agent, const char *host, const char *service,
                                   addr_record_t *records, size_t count) {
	if (agent_transport_resolve_hostnames_enabled(agent) && !addr_is_numeric_hostname(host)) {
		if (!*host || strlen(host) > 255)
			return -1;
		memset(records, 0, sizeof(*records));
		records->socktype = SOCK_DGRAM;
		return 1;
	}
	return addr_resolve(host, service, SOCK_DGRAM, records, count);
}

bool agent_transport_pin_server(juice_agent_t *agent, agent_stun_entry_t *entry,
                                const addr_record_t *src, const addr_record_t *relayed) {
	if (!entry->destination_hostname)
		return true;
	if (relayed || !src->len || src->socktype != SOCK_DGRAM)
		return false;
	if (entry->record.len)
		return addr_record_is_equal(&entry->record, src, true);
	if (entry->state != AGENT_STUN_ENTRY_STATE_PENDING ||
	    addr_get_port((const struct sockaddr *)&src->addr) != entry->destination_port)
		return false;
	if (entry->type == AGENT_STUN_ENTRY_TYPE_RELAY) {
		for (int i = 0; i < agent->entries_count; ++i) {
			agent_stun_entry_t *other = agent->entries + i;
			if (other != entry && other->type == AGENT_STUN_ENTRY_TYPE_RELAY &&
			    other->record.len && addr_record_is_equal(&other->record, src, true)) {
				entry->state = AGENT_STUN_ENTRY_STATE_FAILED;
				entry->next_transmission = 0;
				agent_update_gathering_done(agent);
				return false;
			}
		}
	}
	// Keep the selected server for the lifetime of this UDP association.
	entry->record = *src;
	return true;
}

bool agent_transport_pin_candidate(juice_agent_t *agent, agent_stun_entry_t *entry,
                                   const addr_record_t *src) {
	ice_candidate_pair_t *pair = entry->pair;
	if (!src->len || src->socktype != SOCK_DGRAM) {
		entry->state = AGENT_STUN_ENTRY_STATE_FAILED;
		entry->next_transmission = 0;
		pair->state = ICE_CANDIDATE_PAIR_STATE_FAILED;
		return false;
	}
	entry->record = *src;
	pair->remote->resolved = *src;
	ice_update_candidate_pair(pair, agent->mode == AGENT_MODE_CONTROLLING);
	agent_update_ordered_pairs(agent);
	return true;
}
