/**
 * Copyright (c) 2022 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "conn_mux.h"
#include "agent_transport.h"
#include "agent.h"
#include "log.h"
#include "socket.h"
#include "stun.h"
#include "thread.h"
#include "udp.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

#define BUFFER_SIZE 4096
#define INITIAL_MAP_SIZE 16

typedef enum map_entry_type {
	MAP_ENTRY_TYPE_EMPTY = 0,
	MAP_ENTRY_TYPE_DELETED,
	MAP_ENTRY_TYPE_FULL
} map_entry_type_t;

typedef struct map_entry {
	map_entry_type_t type;
	juice_agent_t *agent;
	addr_record_t record;
} map_entry_t;

typedef struct registry_impl {
	int conn_mux_registries_index;
	uint16_t port;
	thread_t thread;
	socket_t sock;
	mutex_t send_mutex;
	int send_ds;
	map_entry_t *map;
	int map_size;
	int map_count;
	bool started;
	juice_cb_mux_incoming_t cb_mux_incoming;
	void *mux_incoming_user_ptr;
} registry_impl_t;

typedef struct conn_impl {
	conn_registry_t *registry;
	socket_t udp_sock;
	int transport_index;
	int udp_index;
	timestamp_t next_timestamp;
	bool finished;
} conn_impl_t;

static conn_registry_t **conn_mux_registries;
static int conn_mux_registries_size;
static int conn_mux_registries_count;

conn_registry_t *conn_mux_get_registry(udp_socket_config_t *config) {
	for (int i = 0; i < conn_mux_registries_size; i++) {
		if (!conn_mux_registries[i]) {
			continue;
		}

		conn_registry_t *registry = conn_mux_registries[i];
		registry_impl_t *impl = registry->impl;

		if (impl->port >= config->port_begin && (config->port_end == 0 || impl->port <= config->port_end)) {
			return registry;
		}
	}

	return NULL;
}

static int conn_mux_add_registry(conn_registry_t *registry) {
	int i = 0;
		while (i < conn_mux_registries_size && conn_mux_registries[i])
			++i;

	if (i == conn_mux_registries_size) {
		int new_size = conn_mux_registries_size * 2;

		if (new_size == 0) {
			new_size = 1;
		}

		JLOG_DEBUG("Reallocating registries array, new_size=%d", new_size);
		assert(new_size > 0);

		conn_registry_t **new_registries =
				realloc(conn_mux_registries, new_size * sizeof(conn_registry_t *));
		if (!new_registries) {
			JLOG_FATAL("Memory reallocation failed for registries array");
			return -1;
		}

		conn_mux_registries = new_registries;
		conn_mux_registries_size = new_size;
		memset(conn_mux_registries + i, 0, (new_size - i) * sizeof(conn_registry_t *));
	}

	conn_mux_registries[i] = registry;
	++conn_mux_registries_count;

	registry_impl_t *impl = registry->impl;
	impl->conn_mux_registries_index = i;

	return 0;
}

static bool is_ready(const juice_agent_t *agent) {
	if (!agent)
		return false;

	conn_impl_t *conn_impl = agent->conn_impl;
	if (!conn_impl || conn_impl->finished)
		return false;

	return true;
}

static void close_agent_transport(juice_agent_t *agent) {
	if (!agent_transport_enabled(agent))
		return;
	conn_impl_t *conn_impl = agent->conn_impl;
	registry_impl_t *registry_impl = conn_impl->registry->impl;
	mutex_lock(&registry_impl->send_mutex);
	agent_transport_close(agent);
	mutex_unlock(&registry_impl->send_mutex);
}

static map_entry_t *find_map_entry(registry_impl_t *impl, const addr_record_t *record,
                                   bool allow_deleted);
static int insert_map_entry(registry_impl_t *impl, const addr_record_t *record,
                            juice_agent_t *agent);
static int remove_map_entries(registry_impl_t *impl, juice_agent_t *agent);
static int grow_map(registry_impl_t *impl, int new_size);

static map_entry_t *find_map_entry(registry_impl_t *impl, const addr_record_t *record,
                                   bool allow_deleted) {
	unsigned long key = addr_record_hash(record, false) % impl->map_size;
	unsigned long pos = key;
	while (true) {
		map_entry_t *entry = impl->map + pos;
		if (entry->type == MAP_ENTRY_TYPE_EMPTY ||
		    addr_record_is_equal(&entry->record, record, true)) // compare ports
			break;

		if (entry->type == MAP_ENTRY_TYPE_DELETED && allow_deleted)
			break;

		pos = (pos + 1) % impl->map_size;
		if (pos == key)
			return NULL;
	}
	return impl->map + pos;
}

static int insert_map_entry(registry_impl_t *impl, const addr_record_t *record,
                            juice_agent_t *agent) {

	map_entry_t *entry = find_map_entry(impl, record, true); // allow deleted
	if (!entry || (entry->type != MAP_ENTRY_TYPE_FULL && impl->map_count * 2 >= impl->map_size)) {
		grow_map(impl, impl->map_size * 2);
		return insert_map_entry(impl, record, agent);
	}

	if (entry->type != MAP_ENTRY_TYPE_FULL)
		++impl->map_count;

	entry->type = MAP_ENTRY_TYPE_FULL;
	entry->agent = agent;
	entry->record = *record;

	JLOG_VERBOSE("Added map entry, count=%d", impl->map_count);
	return 0;
}

static int remove_map_entries(registry_impl_t *impl, juice_agent_t *agent) {
	int count = 0;
	for (int i = 0; i < impl->map_size; ++i) {
		map_entry_t *entry = impl->map + i;
		if (entry->type == MAP_ENTRY_TYPE_FULL && entry->agent == agent) {
			entry->type = MAP_ENTRY_TYPE_DELETED;
			entry->agent = NULL;
			++count;
		}
	}

	assert(impl->map_count >= count);
	impl->map_count -= count;

	JLOG_VERBOSE("Removed %d map entries, count=%d", count, impl->map_count);
	return 0;
}

static int grow_map(registry_impl_t *impl, int new_size) {
	if (new_size <= impl->map_size)
		return 0;

	JLOG_DEBUG("Growing map, new_size=%d", new_size);

	map_entry_t *new_map = calloc(1, new_size * sizeof(map_entry_t));
	if (!new_map) {
		JLOG_FATAL("Memory allocation failed for map");
		return -1;
	}

	map_entry_t *old_map = impl->map;
	int old_size = impl->map_size;
	impl->map = new_map;
	impl->map_size = new_size;
	impl->map_count = 0;

	for (int i = 0; i < old_size; ++i) {
		map_entry_t *old_entry = old_map + i;
		if (old_entry->type == MAP_ENTRY_TYPE_FULL)
			insert_map_entry(impl, &old_entry->record, old_entry->agent);
	}

	free(old_map);
	return 0;
}

int conn_mux_prepare(conn_registry_t *registry, struct pollfd **pfds, timestamp_t *next_timestamp);
int conn_mux_process(conn_registry_t *registry, struct pollfd *pfd);
int conn_mux_recv(conn_registry_t *registry, char *buffer, size_t size, addr_record_t *src);
void conn_mux_fail(conn_registry_t *registry);
int conn_mux_run(conn_registry_t *registry);

static thread_return_t THREAD_CALL conn_mux_thread_entry(void *arg) {
	thread_set_name_self("juice mux");
	conn_registry_t *registry = (conn_registry_t *)arg;
	conn_mux_run(registry);
	return (thread_return_t)0;
}

int conn_mux_registry_init(conn_registry_t *registry, udp_socket_config_t *config) {
	(void)config;
	registry_impl_t *registry_impl = calloc(1, sizeof(registry_impl_t));
	if (!registry_impl) {
		JLOG_FATAL("Memory allocation failed for connections registry impl");
		return -1;
	}

	registry_impl->map = calloc(INITIAL_MAP_SIZE, sizeof(map_entry_t));
	if (!registry_impl->map) {
		JLOG_FATAL("Memory allocation failed for map");
		free(registry_impl);
		return -1;
	}
	registry_impl->map_size = INITIAL_MAP_SIZE;
	registry_impl->map_count = 0;
	registry_impl->conn_mux_registries_index = -1;

	registry_impl->sock = udp_create_socket(config);
	if (registry_impl->sock == INVALID_SOCKET) {
		JLOG_FATAL("UDP socket creation failed");
		free(registry_impl->map);
		free(registry_impl);
		return -1;
	}

	registry_impl->port = udp_get_port(registry_impl->sock);

	mutex_init(&registry_impl->send_mutex, 0);
	registry->impl = registry_impl;
	if (conn_mux_add_registry(registry)) {
		JLOG_FATAL("Could not add registry");
		goto error;
	}

	JLOG_DEBUG("Starting connections thread");
	int ret = thread_init(&registry_impl->thread, conn_mux_thread_entry, registry);
	if (ret) {
		JLOG_FATAL("Thread creation failed, error=%d", ret);
		if (registry_impl->conn_mux_registries_index >= 0) {
			conn_mux_registries[registry_impl->conn_mux_registries_index] = NULL;
			--conn_mux_registries_count;
			registry_impl->conn_mux_registries_index = -1;
		}
		goto error;
	}
	return 0;

error:
	mutex_destroy(&registry_impl->send_mutex);
	closesocket(registry_impl->sock);
	free(registry_impl->map);
	free(registry_impl);
	registry->impl = NULL;
	return -1;
}

void conn_mux_registry_cleanup(conn_registry_t *registry) {
	registry_impl_t *registry_impl = registry->impl;

	JLOG_VERBOSE("Waiting for connections thread");
	thread_join(registry_impl->thread, NULL);

	if (registry_impl->conn_mux_registries_index > -1) {
		int i = registry_impl->conn_mux_registries_index;
		assert(conn_mux_registries[i] == registry);
		conn_mux_registries[i] = NULL;
		registry_impl->conn_mux_registries_index = -1;
	}

	assert(conn_mux_registries_count > 0);
	--conn_mux_registries_count;

	mutex_destroy(&registry_impl->send_mutex);
	closesocket(registry_impl->sock);
	free(registry_impl->map);
	free(registry->impl);
	registry->impl = NULL;
}

static short poll_events_from_transport(unsigned int events) {
	short result = 0;
	if (events & TRANSPORT_EVENT_READ) result |= POLLIN;
	if (events & TRANSPORT_EVENT_WRITE) result |= POLLOUT;
	return result;
}

static unsigned int transport_events_from_poll(short events) {
	unsigned int result = 0;
	if (events & (POLLIN | POLLPRI)) result |= TRANSPORT_EVENT_READ;
	if (events & POLLOUT) result |= TRANSPORT_EVENT_WRITE;
	if (events & (POLLERR | POLLHUP | POLLNVAL)) result |= TRANSPORT_EVENT_ERROR;
	return result;
}

int conn_mux_prepare(conn_registry_t *registry, struct pollfd **out_pfds,
                     timestamp_t *next_timestamp) {
	*next_timestamp = current_timestamp() + 60000;
	mutex_lock(&registry->mutex);
	registry_impl_t *impl = registry->impl;
	if (impl->started && registry->agents_count == 0 && !impl->cb_mux_incoming) {
		mutex_unlock(&registry->mutex);
		return 0;
	}
	size_t capacity = 1;
	for (int i = 0; i < registry->agents_size; ++i) {
		juice_agent_t *agent = registry->agents[i];
		if (!is_ready(agent)) continue;
		conn_impl_t *conn_impl = agent->conn_impl;
		conn_impl->transport_index = -1;
		conn_impl->udp_index = -1;
		if (agent_transport_enabled(agent)) capacity += 2;
		if (*next_timestamp > conn_impl->next_timestamp)
			*next_timestamp = conn_impl->next_timestamp;
		if (agent_transport_enabled(agent) && agent_transport_ready(agent) == 0) {
			timestamp_t deadline = agent_transport_deadline(agent);
			if (*next_timestamp > deadline) *next_timestamp = deadline;
		}
	}
	struct pollfd *pfds = realloc(*out_pfds, capacity * sizeof(struct pollfd));
	if (!pfds) {
		JLOG_FATAL("Memory allocation for mux poll descriptors failed");
		mutex_unlock(&registry->mutex);
		return -1;
	}
	*out_pfds = pfds;
	memset(pfds, 0, capacity * sizeof(struct pollfd));
	pfds[0].fd = impl->sock;
	pfds[0].events = POLLIN;
	nfds_t index = 1;
	for (int i = 0; i < registry->agents_size; ++i) {
		juice_agent_t *agent = registry->agents[i];
		if (!is_ready(agent) || !agent_transport_enabled(agent)) continue;
		conn_impl_t *conn_impl = agent->conn_impl;
		transport_event_t event;
		if (agent_transport_event_prepare(agent, &event) > 0) {
			conn_impl->transport_index = (int)index;
			pfds[index].fd = event.socket;
			pfds[index].events = poll_events_from_transport(event.interests);
			++index;
		}
		conn_impl->udp_index = (int)index;
		pfds[index].fd = conn_impl->udp_sock;
		pfds[index].events = POLLIN;
		++index;
	}
	mutex_unlock(&registry->mutex);
	return (int)index;
}

static juice_agent_t *lookup_agent(conn_registry_t *registry, char *buf, size_t len,
                                   const addr_record_t *src) {
	JLOG_VERBOSE("Looking up agent from address");

	registry_impl_t *registry_impl = registry->impl;
	map_entry_t *entry = find_map_entry(registry_impl, src, false);
	juice_agent_t *agent = entry && entry->type == MAP_ENTRY_TYPE_FULL ? entry->agent : NULL;
	if (agent) {
		JLOG_DEBUG("Found agent from address");
		return agent;
	}

	if (!is_stun_datagram(buf, len)) {
		JLOG_INFO("Got non-STUN message from unknown source address");
		return NULL;
	}

	JLOG_VERBOSE("Looking up agent from STUN message content");

	stun_message_t msg;
	if (stun_read(buf, len, &msg) < 0) {
		JLOG_ERROR("STUN message reading failed");
		return NULL;
	}

	if (msg.msg_class == STUN_CLASS_REQUEST && msg.msg_method == STUN_METHOD_BINDING &&
	    msg.has_integrity) {
		// Binding request from peer
		char username[STUN_MAX_USERNAME_LEN];
		strcpy(username, msg.credentials.username);
		char *separator = strchr(username, ':');
		if (!separator) {
			JLOG_WARN("STUN username invalid, username=\"%s\"", username);
			return NULL;
		}
		*separator = '\0';
		const char *local_ufrag = username;
		for (int i = 0; i < registry->agents_size; ++i) {
			agent = registry->agents[i];
			if (is_ready(agent)) {
				if (strcmp(local_ufrag, agent->local.ice_ufrag) == 0) {
					JLOG_DEBUG("Found agent from ICE ufrag");
					insert_map_entry(registry_impl, src, agent);
					return agent;
				}
			}
		}

		registry_impl_t *impl = registry->impl;

		if (impl->cb_mux_incoming) {
			JLOG_DEBUG("Found STUN request with unknown ICE ufrag");
			char host[ADDR_MAX_NUMERICHOST_LEN];
			if (getnameinfo((const struct sockaddr *)&src->addr, src->len, host, ADDR_MAX_NUMERICHOST_LEN, NULL, 0, NI_NUMERICHOST)) {
				JLOG_ERROR("getnameinfo failed, errno=%d", sockerrno);
				return NULL;
			}

			juice_mux_binding_request_t incoming_info;

			incoming_info.local_ufrag = local_ufrag;
			incoming_info.remote_ufrag = separator + 1;
			incoming_info.address = host;
			incoming_info.port = addr_get_port((struct sockaddr *)src);

			impl->cb_mux_incoming(&incoming_info, impl->mux_incoming_user_ptr);

			return NULL;
		}
	} else {
		if (!STUN_IS_RESPONSE(msg.msg_class)) {
			JLOG_INFO("Got unexpected STUN message from unknown source address");
			return NULL;
		}

		for (int i = 0; i < registry->agents_size; ++i) {
			agent = registry->agents[i];
			if (is_ready(agent)) {
				if (agent_find_entry_from_transaction_id(agent, msg.transaction_id)) {
					JLOG_DEBUG("Found agent from transaction ID");
					return agent;
				}
			}
		}
	}

	return NULL;
}

int conn_mux_process(conn_registry_t *registry, struct pollfd *pfds) {
	mutex_lock(&registry->mutex);
	if (pfds[0].revents & (POLLNVAL | POLLERR)) {
		JLOG_ERROR("Error when polling shared mux socket");
		conn_mux_fail(registry);
		mutex_unlock(&registry->mutex);
		return -1;
	}
	char buffer[BUFFER_SIZE];
	addr_record_t src;
	if (pfds[0].revents & POLLIN) {
		int left = 1000, ret = 0;
		while (left--) {
			ret = conn_mux_recv(registry, buffer, BUFFER_SIZE, &src);
			if (ret <= 0) break;
			juice_agent_t *agent = lookup_agent(registry, buffer, (size_t)ret, &src);
			if (!agent || !is_ready(agent)) continue;
			conn_impl_t *conn_impl = agent->conn_impl;
			if (agent_conn_recv(agent, buffer, (size_t)ret, &src) != 0) {
				JLOG_WARN("Agent receive failed");
				conn_impl->finished = true;
				continue;
			}
			conn_impl->next_timestamp = current_timestamp();
		}
		if (ret < 0) {
			conn_mux_fail(registry);
			mutex_unlock(&registry->mutex);
			return -1;
		}
	}

	for (int i = 0; i < registry->agents_size; ++i) {
		juice_agent_t *agent = registry->agents[i];
		if (!is_ready(agent)) continue;
		conn_impl_t *conn_impl = agent->conn_impl;
		if (agent_transport_enabled(agent)) {
			if (conn_impl->transport_index >= 0) {
				struct pollfd *pfd = pfds + conn_impl->transport_index;
				if (pfd->revents) {
					transport_event_t event = {pfd->fd, 0, transport_events_from_poll(pfd->revents)};
					int event_status = agent_transport_event_process(agent, conn_impl->udp_sock, &event);
					if (event_status < 0) {
						JLOG_WARN("Transport event processing failed");
						close_agent_transport(agent);
						conn_impl->finished = true;
						agent_conn_fail(agent);
						continue;
					}
					if (event_status > 0) {
						JLOG_WARN("Transport control connection lost");
						close_agent_transport(agent);
						conn_impl->finished = true;
						agent_conn_fail(agent);
						continue;
					}
				}
			}
			int open_status = agent_transport_ready(agent);
			if (open_status < 0) {
				close_agent_transport(agent);
				conn_impl->finished = true;
				agent_conn_fail(agent);
				continue;
			}
			if (open_status == 0)
				continue;
			if (agent_transport_ready(agent) == 1 && agent->gathering_pending) {
				agent->gathering_pending = false;
				if (agent_finish_gathering(agent) < 0) {
					close_agent_transport(agent);
					conn_impl->finished = true;
					agent_conn_fail(agent);
					continue;
				}
			}
			if (conn_impl->udp_index >= 0 &&
			    (pfds[conn_impl->udp_index].revents & (POLLERR | POLLNVAL))) {
				JLOG_WARN("Transport UDP socket error");
				close_agent_transport(agent);
				conn_impl->finished = true;
				agent_conn_fail(agent);
				continue;
			}
			if (conn_impl->udp_index >= 0 && (pfds[conn_impl->udp_index].revents & POLLIN)) {
				int left = 1000, ret = 0;
				while (left--) {
					ret = agent_transport_recv(agent, conn_impl->udp_sock, buffer, BUFFER_SIZE, &src);
					if (ret == 0) continue;
					if (ret <= 0) break;
					if (agent_conn_recv(agent, buffer, (size_t)ret, &src) != 0) {
						close_agent_transport(agent);
						conn_impl->finished = true;
						break;
					}
				}
				if (conn_impl->finished) {
					agent_conn_fail(agent);
					continue;
				}
				if (ret < 0 && ret != -SEAGAIN && ret != -SEWOULDBLOCK) {
					JLOG_WARN("Transport UDP receive failed");
					close_agent_transport(agent);
					conn_impl->finished = true;
					agent_conn_fail(agent);
					continue;
				}
				conn_impl->next_timestamp = current_timestamp();
			}
		}
		if (conn_impl->next_timestamp <= current_timestamp()) {
			if (agent_conn_update(agent, &conn_impl->next_timestamp) != 0) {
				JLOG_WARN("Agent update failed");
				conn_impl->finished = true;
			}
		}
	}
	mutex_unlock(&registry->mutex);
	return 0;
}

int conn_mux_recv(conn_registry_t *registry, char *buffer, size_t size, addr_record_t *src) {
	JLOG_VERBOSE("Receiving datagram");
	registry_impl_t *registry_impl = registry->impl;
	int len;
	while ((len = udp_recvfrom(registry_impl->sock, buffer, size, src)) == 0) {
		// Empty datagram (used to interrupt)
	}

	if (len < 0) {
		if (sockerrno == SEAGAIN || sockerrno == SEWOULDBLOCK) {
			JLOG_VERBOSE("No more datagrams to receive");
			return 0;
		}
		JLOG_ERROR("recvfrom failed, errno=%d", sockerrno);
		return -1;
	}

	addr_unmap_inet6_v4mapped((struct sockaddr *)&src->addr, &src->len);
	return len; // len > 0
}

void conn_mux_fail(conn_registry_t *registry) {
	for (int i = 0; i < registry->agents_size; ++i) {
		juice_agent_t *agent = registry->agents[i];
		if (is_ready(agent)) {
			conn_impl_t *conn_impl = agent->conn_impl;
			close_agent_transport(agent);
			agent_conn_fail(agent);
			conn_impl->finished = true;
		}
	}
}

int conn_mux_run(conn_registry_t *registry) {
	struct pollfd *pfds = NULL;
	timestamp_t next_timestamp;
	int count;
	while ((count = conn_mux_prepare(registry, &pfds, &next_timestamp)) > 0) {
		timediff_t timediff = next_timestamp - current_timestamp();
		if (timediff < 0)
			timediff = 0;
		else if (timediff > 1000)
			timediff = 1000; // Periodically recheck registry lifecycle if an interrupt is lost.
		int ret = poll(pfds, (nfds_t)count, (int)timediff);
		if (ret < 0) {
			if (sockerrno == SEINTR || sockerrno == SEAGAIN) continue;
			JLOG_FATAL("poll failed, errno=%d", sockerrno);
			break;
		}
		if (conn_mux_process(registry, pfds) < 0) break;
	}
	free(pfds);
	JLOG_DEBUG("Leaving connections thread");
	return 0;
}

int conn_mux_init(juice_agent_t *agent, conn_registry_t *registry, udp_socket_config_t *config) {
	registry_impl_t *registry_impl = registry->impl;
	registry_impl->started = true;
	conn_impl_t *conn_impl = calloc(1, sizeof(conn_impl_t));
	if (!conn_impl) {
		JLOG_FATAL("Memory allocation failed for connection impl");
		return -1;
	}
	conn_impl->registry = registry;
	conn_impl->udp_sock = INVALID_SOCKET;
	conn_impl->transport_index = -1;
	conn_impl->udp_index = -1;
	conn_impl->next_timestamp = current_timestamp();
	if (agent_transport_enabled(agent)) {
		// A private UDP socket associates relay traffic with this agent; the relay endpoint
		// alone cannot distinguish multiple agents sharing the MUX registry.
		udp_socket_config_t transport_config = *config;
		transport_config.port_begin = 0;
		transport_config.port_end = 0;
		conn_impl->udp_sock = udp_create_socket(&transport_config);
		if (conn_impl->udp_sock == INVALID_SOCKET) {
			free(conn_impl);
			return -1;
		}
	}
	agent->conn_impl = conn_impl;
	return 0;
}

void conn_mux_cleanup(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	conn_registry_t *registry = conn_impl->registry;

	mutex_lock(&registry->mutex);
	registry_impl_t *registry_impl = registry->impl;
	remove_map_entries(registry_impl, agent);
	mutex_unlock(&registry->mutex);

	conn_mux_interrupt(agent);
	if (conn_impl->udp_sock != INVALID_SOCKET) {
		registry_impl_t *registry_impl = registry->impl;
		mutex_lock(&registry_impl->send_mutex);
		closesocket(conn_impl->udp_sock);
		mutex_unlock(&registry_impl->send_mutex);
	}
	free(conn_impl);
	agent->conn_impl = NULL;
}

void conn_mux_lock(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	conn_registry_t *registry = conn_impl->registry;
	mutex_lock(&registry->mutex);
}

void conn_mux_unlock(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	conn_registry_t *registry = conn_impl->registry;
	mutex_unlock(&registry->mutex);
}

int conn_mux_interrupt_registry(conn_registry_t *registry) {
	JLOG_VERBOSE("Interrupting connections thread");

	registry_impl_t *registry_impl = registry->impl;
	mutex_lock(&registry_impl->send_mutex);
	char dummy = 0; // Some C libraries might error out on NULL pointers
	if (udp_sendto_self(registry_impl->sock, &dummy, 0) < 0) {
		if (sockerrno != SEAGAIN && sockerrno != SEWOULDBLOCK) {
			JLOG_WARN("Failed to interrupt poll by triggering socket, errno=%d", sockerrno);
		}
		mutex_unlock(&registry_impl->send_mutex);
		return -1;
	}
	mutex_unlock(&registry_impl->send_mutex);
	return 0;
}

int conn_mux_interrupt(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	conn_registry_t *registry = conn_impl->registry;

	mutex_lock(&registry->mutex);
	conn_impl->next_timestamp = current_timestamp();
	mutex_unlock(&registry->mutex);

	return conn_mux_interrupt_registry(registry);
}

int conn_mux_send(juice_agent_t *agent, const addr_record_t *dst, const char *data, size_t size,
                  int ds) {
	conn_impl_t *conn_impl = agent->conn_impl;
	registry_impl_t *registry_impl = conn_impl->registry->impl;

	mutex_lock(&registry_impl->send_mutex);

	socket_t sock = conn_impl->udp_sock != INVALID_SOCKET ? conn_impl->udp_sock : registry_impl->sock;
	if (agent_transport_enabled(agent)) {
		if (udp_set_diffserv(sock, ds) < 0)
			JLOG_VERBOSE("Unable to set Differentiated Services field");
	} else if (registry_impl->send_ds >= 0 && registry_impl->send_ds != ds) {
		JLOG_VERBOSE("Setting Differentiated Services field to 0x%X", ds);
		if (udp_set_diffserv(sock, ds) == 0)
			registry_impl->send_ds = ds;
		else
			registry_impl->send_ds = -1;
	}

	JLOG_VERBOSE("Sending datagram, size=%d", size);

	int ret;
	if (agent_transport_enabled(agent)) {
		ret = agent_transport_send(agent, sock, dst, data, size);
	} else {
		ret = udp_sendto(sock, data, size, dst);
		if (ret < 0) ret = -sockerrno;
	}
	if (ret < 0) {
		if (ret == -SEAGAIN || ret == -SEWOULDBLOCK)
			JLOG_INFO("Send failed, buffer is full");
		else if (ret == -SEMSGSIZE)
			JLOG_WARN("Send failed, datagram is too large");
		else
			JLOG_WARN("Send failed, errno=%d", -ret);
	}

	mutex_unlock(&registry_impl->send_mutex);
	return ret;
}

int conn_mux_send_domain(juice_agent_t *agent, const char *host, uint16_t port,
                         const char *data, size_t size, int ds) {
	conn_impl_t *conn_impl = agent->conn_impl;
	if (agent_transport_enabled(agent)) {
		if (conn_impl->udp_sock == INVALID_SOCKET)
			return -1;
		registry_impl_t *registry_impl = conn_impl->registry->impl;
		mutex_lock(&registry_impl->send_mutex);
		if (udp_set_diffserv(conn_impl->udp_sock, ds) < 0)
			JLOG_VERBOSE("Unable to set Differentiated Services field");
		int ret = agent_transport_send_domain(agent, conn_impl->udp_sock, host, port, data, size);
		mutex_unlock(&registry_impl->send_mutex);
		return ret;
	}

	char service[ADDR_MAX_NUMERICSERV_LEN];
	snprintf(service, sizeof(service), "%hu", port);
	addr_record_t records[8];
	int count = addr_resolve(host, service, SOCK_DGRAM, records, 8);
	for (int i = 0; i < count; ++i) {
		int ret = conn_mux_send(agent, records + i, data, size, ds);
		if (ret >= 0)
			return ret;
	}
	return -1;
}

int conn_mux_get_addrs(juice_agent_t *agent, addr_record_t *records, size_t size) {
	conn_impl_t *conn_impl = agent->conn_impl;
	registry_impl_t *registry_impl = conn_impl->registry->impl;

	if (agent_transport_enabled(agent))
		return 0;
	return udp_get_addrs(registry_impl->sock, records, size);
}

int conn_mux_stop_listen(conn_registry_t *registry) {
	registry_impl_t *registry_impl = registry->impl;
	if (!registry_impl) {
		JLOG_VERBOSE("conn_mux_stop_listen No registry impl found");
		return -1;
	}

	JLOG_VERBOSE("conn_mux_stop_listen Removing mux handler callback");
	registry_impl->cb_mux_incoming = NULL;
	registry_impl->mux_incoming_user_ptr = NULL;

	return conn_mux_interrupt_registry(registry);
}

int conn_mux_listen(conn_registry_t *registry, juice_cb_mux_incoming_t cb, void *user_ptr) {
	if (!cb) {
		return conn_mux_stop_listen(registry);
	}

	registry_impl_t *registry_impl = registry->impl;
	if (!registry_impl) {
		JLOG_VERBOSE("conn_mux_listen No registry impl found");
		return -1;
	}

	if (registry_impl->cb_mux_incoming) {
		JLOG_VERBOSE("conn_mux_listen Callback already registered\n");
		return -1;
	}

	registry_impl->cb_mux_incoming = cb;
	registry_impl->mux_incoming_user_ptr = user_ptr;

	return 0;
}

bool conn_mux_can_release_registry(conn_registry_t *registry) {
	registry_impl_t *registry_impl = registry->impl;

	if (!registry_impl) {
		JLOG_VERBOSE("conn_mux_can_release_registry No registry impl found");
		return true;
	}

	return registry_impl->cb_mux_incoming == NULL;
}
