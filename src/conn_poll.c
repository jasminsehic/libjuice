/**
 * Copyright (c) 2022 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "conn_poll.h"
#include "agent.h"
#include "log.h"
#include "socket.h"
#include "socks5.h"
#include "tcp.h"
#include "thread.h"
#include "udp.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

#define BUFFER_SIZE 4096

static socks5_t *conn_poll_get_proxy(const juice_agent_t *agent) {
	return (socks5_t *)agent->conn_transport;
}

int conn_poll_proxy_set(juice_agent_t *agent, const juice_socks5_proxy_t *config) {
	socks5_t *proxy = socks5_create(config->host, config->port, config->username,
	                                config->password, config->proxy_hostnames);
	if (!proxy)
		return JUICE_ERR_FAILED;
	if (agent->conn_transport)
		socks5_destroy(conn_poll_get_proxy(agent));
	agent->conn_transport = proxy;
	return JUICE_ERR_SUCCESS;
}

void conn_poll_proxy_destroy(juice_agent_t *agent) {
	if (!agent->conn_transport)
		return;
	socks5_destroy(conn_poll_get_proxy(agent));
	agent->conn_transport = NULL;
}

bool conn_poll_proxy_enabled(const juice_agent_t *agent) {
	return agent->conn_transport != NULL;
}

bool conn_poll_proxy_hostnames(const juice_agent_t *agent) {
	return agent->conn_transport && socks5_proxy_hostnames(conn_poll_get_proxy(agent));
}

int conn_poll_proxy_open(juice_agent_t *agent, const udp_socket_config_t *config) {
	return agent->conn_transport ? socks5_open(conn_poll_get_proxy(agent), config) : 0;
}

int conn_poll_proxy_ready(const juice_agent_t *agent) {
	return agent->conn_transport ? socks5_open_status(conn_poll_get_proxy(agent)) : 1;
}

void conn_poll_proxy_close(juice_agent_t *agent) {
	if (agent->conn_transport)
		socks5_close(conn_poll_get_proxy(agent));
}

int conn_poll_proxy_get_server(juice_agent_t *agent, addr_record_t *server) {
	return agent->conn_transport ? socks5_get_server(conn_poll_get_proxy(agent), server) : -1;
}


typedef struct registry_impl {
	thread_t thread;
#ifdef _WIN32
	socket_t interrupt_sock;
#else
	int interrupt_pipe_out;
	int interrupt_pipe_in;
#endif
} registry_impl_t;

typedef enum conn_state { CONN_STATE_NEW = 0, CONN_STATE_READY, CONN_STATE_FINISHED } conn_state_t;

typedef struct conn_impl {
	conn_registry_t *registry;
	conn_state_t state;
	socket_t udp_sock;
	socket_t tcp_sock;
	tcp_ice_write_context_t tcp_ice_write_context;
	tcp_ice_read_context_t tcp_ice_read_context;
	addr_record_t tcp_dst;
	char tcp_hostname[256];
	uint16_t tcp_port;
	tcp_state_t tcp_state;
	socks5_tcp_t *socks5_tcp;
	mutex_t send_mutex;
	int send_ds;
	timestamp_t next_timestamp;
} conn_impl_t;

typedef struct pfds_record {
	struct pollfd *pfds;
	nfds_t size;
} pfds_record_t;

int conn_poll_prepare(conn_registry_t *registry, pfds_record_t *pfds, timestamp_t *next_timestamp);
int conn_poll_process(conn_registry_t *registry, pfds_record_t *pfds);
void conn_poll_process_udp(juice_agent_t *agent, struct pollfd *pfd);
int conn_poll_recv_udp(socket_t sock, char *buffer, size_t size, addr_record_t *src);
void conn_poll_process_tcp(juice_agent_t *agent, struct pollfd *pfd);
void conn_poll_change_tcp_fail(juice_agent_t *agent);
void conn_poll_change_tcp_state(juice_agent_t *agent, tcp_state_t state);
int conn_poll_run(conn_registry_t *registry);

static thread_return_t THREAD_CALL conn_thread_entry(void *arg) {
	thread_set_name_self("juice poll");
	conn_registry_t *registry = (conn_registry_t *)arg;
	conn_poll_run(registry);
	return (thread_return_t)0;
}

int conn_poll_registry_init(conn_registry_t *registry, udp_socket_config_t *config) {
	(void)config;
	registry_impl_t *registry_impl = calloc(1, sizeof(registry_impl_t));
	if (!registry_impl) {
		JLOG_FATAL("Memory allocation failed for connections registry impl");
		return -1;
	}

#ifdef _WIN32
	udp_socket_config_t interrupt_config;
	memset(&interrupt_config, 0, sizeof(interrupt_config));
	interrupt_config.bind_address = "localhost";
	registry_impl->interrupt_sock = udp_create_socket(&interrupt_config);
	if (registry_impl->interrupt_sock == INVALID_SOCKET) {
		JLOG_FATAL("Dummy socket creation failed");
		free(registry_impl);
		return -1;
	}
#else
	int pipefds[2];
	if (pipe(pipefds)) {
		JLOG_FATAL("Pipe creation failed");
		free(registry_impl);
		return -1;
	}

	fcntl(pipefds[0], F_SETFL, O_NONBLOCK);
	fcntl(pipefds[1], F_SETFL, O_NONBLOCK);
	registry_impl->interrupt_pipe_out = pipefds[1]; // read
	registry_impl->interrupt_pipe_in = pipefds[0];  // write
#endif

	registry->impl = registry_impl;

	JLOG_DEBUG("Starting connections thread");
	int ret = thread_init(&registry_impl->thread, conn_thread_entry, registry);
	if (ret) {
		JLOG_FATAL("Thread creation failed, error=%d", ret);
		goto error;
	}

	return 0;

error:
#ifndef _WIN32
	close(registry_impl->interrupt_pipe_out);
	close(registry_impl->interrupt_pipe_in);
#endif
	free(registry_impl);
	registry->impl = NULL;
	return -1;
}

void conn_poll_registry_cleanup(conn_registry_t *registry) {
	registry_impl_t *registry_impl = registry->impl;

	JLOG_VERBOSE("Waiting for connections thread");
	thread_join(registry_impl->thread, NULL);

#ifdef _WIN32
	closesocket(registry_impl->interrupt_sock);
#else
	close(registry_impl->interrupt_pipe_out);
	close(registry_impl->interrupt_pipe_in);
#endif
	free(registry->impl);
	registry->impl = NULL;
}

int conn_poll_prepare(conn_registry_t *registry, pfds_record_t *pfds, timestamp_t *next_timestamp) {
	timestamp_t now = current_timestamp();
	*next_timestamp = now + 60000;

	mutex_lock(&registry->mutex);
	nfds_t size = 1;
	for (int i = 0; i < registry->agents_size; ++i) {
		juice_agent_t *agent = registry->agents[i];
		if (!agent) {
			continue;
		}

		conn_impl_t *conn_impl = agent->conn_impl;
		if (!conn_impl ||
		    (conn_impl->state != CONN_STATE_NEW && conn_impl->state != CONN_STATE_READY)) {
			continue;
		}

		size++;
		if (agent->conn_transport)
			size++;
		if (conn_impl->tcp_sock != INVALID_SOCKET) {
			size++;
		}
	}

	if (pfds->size != size) {
		struct pollfd *new_pfds = realloc(pfds->pfds, sizeof(struct pollfd) * size);
		if (!new_pfds) {
			JLOG_FATAL("Memory allocation for poll file descriptors failed");
			goto error;
		}
		pfds->pfds = new_pfds;
		pfds->size = size;
	}

	registry_impl_t *registry_impl = registry->impl;
	struct pollfd *interrupt_pfd = pfds->pfds;
	assert(interrupt_pfd);
#ifdef _WIN32
	interrupt_pfd->fd = registry_impl->interrupt_sock;
#else
	interrupt_pfd->fd = registry_impl->interrupt_pipe_in;
#endif
	interrupt_pfd->events = POLLIN;

	nfds_t i = 1;
	for (int j = 0; j < registry->agents_size; ++j) {
		juice_agent_t *agent = registry->agents[j];
		if (!agent)
			continue;

		conn_impl_t *conn_impl = agent->conn_impl;
		if (!conn_impl ||
		    (conn_impl->state != CONN_STATE_NEW && conn_impl->state != CONN_STATE_READY))
			continue;

		if (conn_impl->state == CONN_STATE_NEW)
			conn_impl->state = CONN_STATE_READY;

		if (agent->conn_transport && socks5_open_status(conn_poll_get_proxy(agent)) == 0) {
			timestamp_t deadline = socks5_open_deadline(conn_poll_get_proxy(agent));
			if (*next_timestamp > deadline)
				*next_timestamp = deadline;
		} else if (*next_timestamp > conn_impl->next_timestamp) {
			*next_timestamp = conn_impl->next_timestamp;
		}
		if (agent->conn_transport && conn_impl->tcp_state == TCP_STATE_CONNECTING &&
		    *next_timestamp > socks5_tcp_deadline(conn_impl->socks5_tcp))
			*next_timestamp = socks5_tcp_deadline(conn_impl->socks5_tcp);

		assert(i < pfds->size);

		if (agent->conn_transport)
			i += (nfds_t)socks5_poll_prepare(conn_poll_get_proxy(agent), pfds->pfds + i);

		struct pollfd *udp_pfd = pfds->pfds + i;
		udp_pfd->fd = conn_impl->udp_sock;
		udp_pfd->events = POLLIN;
		i++;

		if (conn_impl->tcp_sock != INVALID_SOCKET) {
			struct pollfd *tcp_pfd = pfds->pfds + i;
			tcp_pfd->fd = conn_impl->tcp_sock;
			if (conn_impl->tcp_state == TCP_STATE_CONNECTING) {
				tcp_pfd->events = agent->conn_transport ? socks5_tcp_events(conn_impl->socks5_tcp) : POLLOUT;
			} else {
				tcp_pfd->events = POLLIN;
				if(conn_impl->tcp_ice_write_context.pending)
					tcp_pfd->events |= POLLOUT;
			}

			i++;
		}
	}

	int count = size > 1 ? (int)size - 1 : (registry->agents_count ? 1 : 0);
	mutex_unlock(&registry->mutex);
	return count;

error:
	mutex_unlock(&registry->mutex);
	return -1;
}

void conn_poll_process_udp(juice_agent_t *agent, struct pollfd *pfd) {
	conn_impl_t *conn_impl = agent->conn_impl;

	if (pfd->revents & POLLNVAL) {
		JLOG_WARN("Invalid socket");
		if (agent->conn_transport) {
			conn_impl->state = CONN_STATE_FINISHED;
			agent_conn_fail(agent);
		}
		return;
	}

	if (pfd->revents & POLLERR) {
		JLOG_WARN("UDP socket error");
		agent_conn_fail(agent);
		conn_impl->state = CONN_STATE_FINISHED;
	}

	if (pfd->revents & POLLIN) {
		char buffer[BUFFER_SIZE];
		addr_record_t src;
		int ret = 0;
		int left = 1000; // limit for fairness between sockets
		while (left--) {
			if (agent->conn_transport) {
				ret = socks5_recv(conn_poll_get_proxy(agent), buffer, BUFFER_SIZE, &src);
				if (ret == 0)
					continue;
			} else {
				ret = conn_poll_recv_udp(conn_impl->udp_sock, buffer, BUFFER_SIZE, &src);
			}
			if (ret <= 0)
				break;

			if (agent_conn_recv(agent, buffer, (size_t)ret, &src) != 0) {
				JLOG_WARN("Agent receive failed");
				conn_impl->state = CONN_STATE_FINISHED;
				break;
			}
		}

		if (conn_impl->state == CONN_STATE_FINISHED)
			return;

		if (ret >= 0) {
			// There are more datagrams but we need to give other sockets a turn
			JLOG_VERBOSE("Fairness limit reached, will continue on next poll");
		} else if (ret == -SEAGAIN || ret == -SEWOULDBLOCK) {
			JLOG_VERBOSE("No more datagrams to receive");
		} else {
			agent_conn_fail(agent);
			conn_impl->state = CONN_STATE_FINISHED;
			return;
		}

		if (agent_conn_update(agent, &conn_impl->next_timestamp) != 0) {
			JLOG_WARN("Agent update failed");
			conn_impl->state = CONN_STATE_FINISHED;
			return;
		}

	} else if (conn_impl->next_timestamp <= current_timestamp()) {
		if (agent_conn_update(agent, &conn_impl->next_timestamp) != 0) {
			JLOG_WARN("Agent update failed");
			conn_impl->state = CONN_STATE_FINISHED;
			return;
		}
	}

}

int conn_poll_recv_udp(socket_t sock, char *buffer, size_t size, addr_record_t *src) {
	JLOG_VERBOSE("Receiving datagram");
	int len;
	while ((len = udp_recvfrom(sock, buffer, size, src)) == 0) {
		// Empty datagram, ignore
	}

	if (len < 0) {
		if (sockerrno != SEAGAIN && sockerrno != SEWOULDBLOCK)
			JLOG_ERROR("recvfrom failed, errno=%d", sockerrno);

		return -sockerrno;
	}

	addr_unmap_inet6_v4mapped((struct sockaddr *)&src->addr, &src->len);
	return len; // len > 0
}

void conn_poll_process_tcp(juice_agent_t *agent, struct pollfd *pfd) {
	conn_impl_t *conn_impl = agent->conn_impl;

	if (conn_impl->tcp_state == TCP_STATE_CONNECTING && agent->conn_transport) {
		if (pfd->revents & (POLLERR | POLLHUP | POLLNVAL)) {
			conn_poll_change_tcp_fail(agent);
			return;
		}
		int ret = socks5_tcp_process(conn_impl->socks5_tcp, conn_impl->tcp_sock, pfd->revents);
		if (ret < 0) {
			JLOG_DEBUG("SOCKS5 TCP CONNECT failed");
			conn_poll_change_tcp_fail(agent);
		} else if (ret > 0) {
			conn_poll_change_tcp_state(agent, TCP_STATE_CONNECTED);
		}
		return;
	}

	if (pfd->revents & POLLNVAL) {
		JLOG_WARN("Invalid socket");
		return;
	}

	if (pfd->revents & POLLERR || (pfd->revents & POLLHUP && !(pfd->revents & POLLIN))) {
		JLOG_DEBUG("TCP connection failed");
		conn_poll_change_tcp_fail(agent);
		return;
	}

	if (pfd->revents & POLLOUT) {
		if (conn_impl->tcp_state == TCP_STATE_CONNECTING) {
			int err = 0;
			socklen_t errlen = sizeof(err);
			if (getsockopt(conn_impl->tcp_sock, SOL_SOCKET, SO_ERROR, (char *)&err, &errlen) != 0) {
				JLOG_DEBUG("Failed to get socket error code");
				conn_poll_change_tcp_fail(agent);
				return;
			}

			if (err != 0) {
				JLOG_DEBUG("TCP connection failed, errno=%d", err);
				conn_poll_change_tcp_fail(agent);
				return;
			}

			conn_poll_change_tcp_state(agent, TCP_STATE_CONNECTED);
		} else {
			tcp_ice_write_context_t *context = &conn_impl->tcp_ice_write_context;
			if(context->pending) {
				int ret = tcp_ice_write(conn_impl->tcp_sock, NULL, 0, context);
				if (ret >= 0) {
					JLOG_DEBUG("Finished sending ICE-TCP datagram");
				} else if (ret == -SEAGAIN || ret == -SEWOULDBLOCK) {
					JLOG_WARN("TCP send failed, errno=%d", -ret);
					conn_poll_change_tcp_fail(agent);
					return;
				}
			}
		}
	}

	if (pfd->revents & POLLIN) {
		int ret = 0;
		int left = 1000; // limit for fairness between sockets
		while (left--) {
			tcp_ice_read_context_t *context = &conn_impl->tcp_ice_read_context;
			if ((ret = tcp_ice_read(conn_impl->tcp_sock, context)) <= 0) {
				break;
			}

			if (agent_conn_recv(agent, context->buffer, (size_t)ret, &conn_impl->tcp_dst) != 0) {
				JLOG_WARN("Agent receive failed");
				conn_impl->state = CONN_STATE_FINISHED;
				break;
			}
		}

		if (conn_impl->state == CONN_STATE_FINISHED)
			return;

		if (ret > 0) {
			// There are more datagrams but we need to give other sockets a turn
			JLOG_VERBOSE("Fairness limit reached, will continue on next poll");
		} else if (ret == -SEAGAIN || ret == -SEWOULDBLOCK) {
			JLOG_VERBOSE("No more ICE-TCP datagrams to receive");
		} else {
			if (ret == 0) JLOG_DEBUG("TCP connection closed");
			else JLOG_DEBUG("TCP connection failed");
			conn_poll_change_tcp_fail(agent);
			return;
		}

		if (agent_conn_update(agent, &conn_impl->next_timestamp) != 0) {
			JLOG_WARN("Agent update failed");
			conn_impl->state = CONN_STATE_FINISHED;
			return;
		}

	} else if (conn_impl->next_timestamp <= current_timestamp()) {
		if (agent_conn_update(agent, &conn_impl->next_timestamp) != 0) {
			JLOG_WARN("Agent update failed");
			conn_impl->state = CONN_STATE_FINISHED;
			return;
		}
	}
}

void conn_poll_change_tcp_fail(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	if (conn_impl->tcp_sock != INVALID_SOCKET) {
		closesocket(conn_impl->tcp_sock);
		conn_impl->tcp_sock = INVALID_SOCKET;
	}
	memset(&conn_impl->tcp_ice_write_context, 0, sizeof(tcp_ice_write_context_t));
	memset(&conn_impl->tcp_ice_read_context, 0, sizeof(tcp_ice_read_context_t));
	conn_poll_change_tcp_state(agent, TCP_STATE_FAILED);
}

void conn_poll_change_tcp_state(juice_agent_t *agent, tcp_state_t state) {
	conn_impl_t *conn_impl = agent->conn_impl;
	if (conn_impl->tcp_state != state) {
		if (conn_impl->tcp_state == TCP_STATE_CONNECTING && state != TCP_STATE_CONNECTING &&
		    conn_impl->socks5_tcp) {
			socks5_tcp_destroy(conn_impl->socks5_tcp);
			conn_impl->socks5_tcp = NULL;
		}
		switch(state) {
			case TCP_STATE_DISCONNECTED:
				JLOG_DEBUG("TCP state changed to disconnected");
				break;
			case TCP_STATE_CONNECTING:
				JLOG_DEBUG("TCP state changed to connecting");
				break;
			case TCP_STATE_CONNECTED:
				JLOG_DEBUG("TCP state changed to connected");
				break;
			case TCP_STATE_FAILED:
				JLOG_DEBUG("TCP state changed to failed");
				break;
			default:
				break;
		}
		conn_impl->tcp_state = state;
		if (agent_conn_tcp_state(agent, &conn_impl->tcp_dst,
		                     conn_impl->tcp_hostname[0] ? conn_impl->tcp_hostname : NULL,
		                     conn_impl->tcp_port, state) != 0) {
			if (conn_impl->tcp_sock != INVALID_SOCKET) {
				closesocket(conn_impl->tcp_sock);
				conn_impl->tcp_sock = INVALID_SOCKET;
			}
			conn_impl->tcp_state = TCP_STATE_DISCONNECTED;
		}
	}
}

int conn_poll_process(conn_registry_t *registry, pfds_record_t *pfds) {
	struct pollfd *interrupt_pfd = pfds->pfds;
	if (interrupt_pfd->revents & POLLIN) {
#ifdef _WIN32
		char dummy;
		addr_record_t src;
		while (udp_recvfrom(interrupt_pfd->fd, &dummy, 1, &src) >= 0) {
			// Ignore
		}
#else
		char dummy;
		while (read(interrupt_pfd->fd, &dummy, 1) > 0) {
			// Ignore
		}
#endif
	}

	mutex_lock(&registry->mutex);

	nfds_t i = 1;
	for (int j = 0; j < registry->agents_size; ++j) {
		juice_agent_t *agent = registry->agents[j];
		if (!agent)
			continue;

		conn_impl_t *conn_impl = agent->conn_impl;
		if (!conn_impl || (conn_impl->state != CONN_STATE_NEW && conn_impl->state != CONN_STATE_READY))
			continue;

		if (i >= pfds->size)
			break;

		if (agent->conn_transport) {
			struct pollfd *proxy_pfd = pfds->pfds + i++;
			int ret = socks5_poll_process(conn_poll_get_proxy(agent), proxy_pfd);
			int open_status = socks5_open_status(conn_poll_get_proxy(agent));
			if (open_status < 0 || ret < 0) {
				JLOG_WARN("SOCKS5 UDP association failed");
				agent->gathering_pending = false;
				conn_poll_proxy_close(agent);
				conn_impl->state = CONN_STATE_FINISHED;
				agent_change_state(agent, JUICE_STATE_FAILED);
				++i; // Skip the UDP descriptor.
				continue;
			}
			if (open_status == 0) {
				++i; // Skip the UDP descriptor until association is ready.
				continue;
			}
			if (ret > 0) {
				JLOG_WARN("SOCKS5 control connection lost");
				mutex_lock(&conn_impl->send_mutex);
				conn_poll_proxy_close(agent);
				mutex_unlock(&conn_impl->send_mutex);
				conn_impl->state = CONN_STATE_FINISHED;
				agent_conn_fail(agent);
				++i; // Skip the UDP descriptor.
				continue;
			}
			if (agent->gathering_pending) {
				agent->gathering_pending = false;
				if (agent_finish_gathering(agent) < 0) {
					conn_impl->state = CONN_STATE_FINISHED;
					++i; // Skip the UDP descriptor.
					continue;
				}
			}
		}

		struct pollfd *udp_pfd = pfds->pfds + i;
		if (udp_pfd->fd != conn_impl->udp_sock)
			break;

		conn_poll_process_udp(agent, udp_pfd);
		i++;
		if (agent->conn_transport && conn_impl->state == CONN_STATE_FINISHED) {
			mutex_lock(&conn_impl->send_mutex);
			conn_poll_proxy_close(agent);
			mutex_unlock(&conn_impl->send_mutex);
		}

		if (conn_impl->tcp_sock == INVALID_SOCKET)
			continue;

		if (i >= pfds->size)
			break;

		struct pollfd *tcp_pfd = pfds->pfds + i;
		if (tcp_pfd->fd != conn_impl->tcp_sock)
			break;

		conn_poll_process_tcp(agent, tcp_pfd);
		i++;
	}

	mutex_unlock(&registry->mutex);
	return 0;
}

int conn_poll_run(conn_registry_t *registry) {
	pfds_record_t pfds;
	pfds.pfds = NULL;
	pfds.size = 0;
	timestamp_t next_timestamp = 0;
	int count;
	while ((count = conn_poll_prepare(registry, &pfds, &next_timestamp)) > 0) {
		timediff_t timediff = next_timestamp - current_timestamp();
		if (timediff < 0)
			timediff = 0;

		JLOG_VERBOSE("Entering poll on %d sockets for %d ms", count, (int)timediff);
		int ret = poll(pfds.pfds, pfds.size, (int)timediff);
		JLOG_VERBOSE("Leaving poll");
		if (ret < 0) {
#ifdef _WIN32
			if (sockerrno == WSAENOTSOCK)
				continue; // prepare again as the fd has been removed
#endif
			if (sockerrno == SEINTR || sockerrno == SEAGAIN) {
				JLOG_VERBOSE("poll interrupted");
				continue;
			} else {
				JLOG_FATAL("poll failed, errno=%d", sockerrno);
				break;
			}
		}

		if (conn_poll_process(registry, &pfds) < 0)
			break;
	}

	JLOG_DEBUG("Leaving connections thread");
	free(pfds.pfds);
	return 0;
}

int conn_poll_init(juice_agent_t *agent, conn_registry_t *registry, udp_socket_config_t *config) {
	conn_impl_t *conn_impl = calloc(1, sizeof(conn_impl_t));
	if (!conn_impl) {
		JLOG_FATAL("Memory allocation failed for connection impl");
		return -1;
	}

	conn_impl->udp_sock = agent->conn_transport ? socks5_udp_socket(conn_poll_get_proxy(agent)) : udp_create_socket(config);
	if (conn_impl->udp_sock == INVALID_SOCKET) {
		JLOG_ERROR("UDP socket creation failed");
		free(conn_impl);
		return -1;
	}

	mutex_init(&conn_impl->send_mutex, 0);
	conn_impl->registry = registry;
	conn_impl->tcp_sock = INVALID_SOCKET;
	conn_impl->tcp_state = TCP_STATE_DISCONNECTED;
	conn_impl->socks5_tcp = NULL;
	memset(&conn_impl->tcp_ice_write_context, 0, sizeof(tcp_ice_write_context_t));
	memset(&conn_impl->tcp_ice_read_context, 0, sizeof(tcp_ice_read_context_t));

	agent->conn_impl = conn_impl;
	return 0;
}

void conn_poll_cleanup(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;

	conn_poll_interrupt(agent);

	mutex_destroy(&conn_impl->send_mutex);
	if (agent->conn_transport)
		conn_poll_proxy_close(agent);
	else
		closesocket(conn_impl->udp_sock);
	if (conn_impl->socks5_tcp)
		socks5_tcp_destroy(conn_impl->socks5_tcp);
	closesocket(conn_impl->tcp_sock);
	free(agent->conn_impl);
	agent->conn_impl = NULL;
}

void conn_poll_lock(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	conn_registry_t *registry = conn_impl->registry;
	mutex_lock(&registry->mutex);
}

void conn_poll_unlock(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	conn_registry_t *registry = conn_impl->registry;
	mutex_unlock(&registry->mutex);
}

int conn_poll_interrupt(juice_agent_t *agent) {
	conn_impl_t *conn_impl = agent->conn_impl;
	conn_registry_t *registry = conn_impl->registry;
	registry_impl_t *registry_impl = registry->impl;

	mutex_lock(&registry->mutex);
	conn_impl->next_timestamp = current_timestamp();
	mutex_unlock(&registry->mutex);

	JLOG_VERBOSE("Interrupting connections thread");

	char dummy = 0;
#ifdef _WIN32
	if (udp_sendto_self(registry_impl->interrupt_sock, &dummy, 0) < 0) {
		if (sockerrno != SEAGAIN && sockerrno != SEWOULDBLOCK) {
			JLOG_WARN("Failed to interrupt poll by triggering socket, errno=%d", sockerrno);
		}
		return -1;
	}
#else
	if (write(registry_impl->interrupt_pipe_out, &dummy, 1) < 0 && errno != EAGAIN &&
	    errno != EWOULDBLOCK) {
		JLOG_WARN("Failed to interrupt poll by writing to pipe, errno=%d", errno);
	}
#endif
	return 0;
}

int conn_poll_send(juice_agent_t *agent, const addr_record_t *dst, const char *data, size_t size,
                   int ds) {
	conn_impl_t *conn_impl = agent->conn_impl;

	mutex_lock(&conn_impl->send_mutex);

	JLOG_VERBOSE("Sending datagram, size=%d", size);

	int ret;
	if (dst->socktype == SOCK_STREAM && (!agent->conn_transport || conn_impl->tcp_state == TCP_STATE_CONNECTED)) {
		tcp_ice_write_context_t *context = &conn_impl->tcp_ice_write_context;
		if (!context->pending) {
			ret = tcp_ice_write(conn_impl->tcp_sock, data, size, context);
			if (context->pending && (ret == SEAGAIN || ret == SEWOULDBLOCK))
				ret = (int)size; // datagram is buffered, consider it sent
		} else {
			// another datagram is buffered, drop
			ret = -SEAGAIN;
		}
	} else if (agent->conn_transport && socks5_udp_socket(conn_poll_get_proxy(agent)) == INVALID_SOCKET) {
		ret = -1;
	} else {
		if (conn_impl->send_ds >= 0 && conn_impl->send_ds != ds) {
			JLOG_VERBOSE("Setting Differentiated Services field to 0x%X", ds);
			if (udp_set_diffserv(conn_impl->udp_sock, ds) == 0)
				conn_impl->send_ds = ds;
			else
				conn_impl->send_ds = -1; // disable for next time
		}

		if (agent->conn_transport) {
			ret = socks5_send(conn_poll_get_proxy(agent), dst, data, size);
		} else {
			ret = udp_sendto(conn_impl->udp_sock, data, size, dst);
			if (ret < 0)
				ret = -sockerrno;
		}
	}

	if (ret < 0) {
		if (ret == -SEAGAIN || ret == -SEWOULDBLOCK)
			JLOG_INFO("Send failed, buffer is full");
		else if (ret == -SEMSGSIZE)
			JLOG_WARN("Send failed, datagram is too large");
		else
			JLOG_WARN("Send failed, errno=%d", -ret);
	}

	mutex_unlock(&conn_impl->send_mutex);
	return ret;
}

int conn_poll_send_domain(juice_agent_t *agent, const char *host, uint16_t port,
                          const char *data, size_t size, int ds) {
	if (!agent->conn_transport || !agent->conn_impl)
		return -1;
	conn_impl_t *conn_impl = agent->conn_impl;
	mutex_lock(&conn_impl->send_mutex);
	if (conn_impl->send_ds >= 0 && conn_impl->send_ds != ds) {
		JLOG_VERBOSE("Setting Differentiated Services field to 0x%X", ds);
		if (udp_set_diffserv(conn_impl->udp_sock, ds) == 0)
			conn_impl->send_ds = ds;
		else
			conn_impl->send_ds = -1;
	}
	int ret = socks5_send_domain(conn_poll_get_proxy(agent), host, port, data, size);
	mutex_unlock(&conn_impl->send_mutex);
	return ret;
}

void conn_poll_tcp_connect(juice_agent_t *agent, const addr_record_t *dst,
                           const char *hostname, uint16_t port) {
	conn_impl_t *conn_impl = agent->conn_impl;

	mutex_lock(&conn_impl->registry->mutex);
	mutex_lock(&conn_impl->send_mutex);
	if (conn_impl->tcp_sock == INVALID_SOCKET) {
		if (JLOG_DEBUG_ENABLED) {
			char dst_str[ADDR_MAX_STRING_LEN];
			addr_record_to_string(dst, dst_str, ADDR_MAX_STRING_LEN);
			JLOG_DEBUG("Attempting ICE-TCP connection to %s", dst_str);
		}
		if (agent->conn_transport) {
			conn_impl->socks5_tcp = socks5_tcp_start(conn_poll_get_proxy(agent), dst, hostname, port,
			                                      &conn_impl->tcp_sock);
		} else {
			conn_impl->tcp_sock = tcp_create_socket(dst);
		}
		memcpy(&conn_impl->tcp_dst, dst, sizeof(conn_impl->tcp_dst));
		if (hostname)
			snprintf(conn_impl->tcp_hostname, sizeof(conn_impl->tcp_hostname), "%s", hostname);
		else
			conn_impl->tcp_hostname[0] = '\0';
		conn_impl->tcp_port = port;
		conn_poll_change_tcp_state(agent, conn_impl->tcp_sock != INVALID_SOCKET ?
		                           TCP_STATE_CONNECTING : TCP_STATE_FAILED);
	}
	mutex_unlock(&conn_impl->send_mutex);
	mutex_unlock(&conn_impl->registry->mutex);
}

int conn_poll_get_addrs(juice_agent_t *agent, addr_record_t *records, size_t size) {
	conn_impl_t *conn_impl = agent->conn_impl;

	return agent->conn_transport ? 0 : udp_get_addrs(conn_impl->udp_sock, records, size);
}
