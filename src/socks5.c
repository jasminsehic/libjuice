/**
 * Copyright (c) 2020 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "socks5.h"
#include "tcp.h"
#include "thread.h"
#include "timestamp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SOCKS5_TIMEOUT 5000
#define SOCKS5_MAX_HEADER 262
#define SOCKS5_MAX_DATAGRAM 65507

typedef enum socks5_udp_phase {
	SOCKS5_UDP_CONNECTING, SOCKS5_UDP_GREETING_WRITE, SOCKS5_UDP_GREETING_READ,
	SOCKS5_UDP_AUTH_WRITE, SOCKS5_UDP_AUTH_READ, SOCKS5_UDP_ASSOCIATE_WRITE,
	SOCKS5_UDP_ASSOCIATE_READ, SOCKS5_UDP_READY, SOCKS5_UDP_FAILED
} socks5_udp_phase_t;

struct socks5 {
	char host[256];
	char username[256];
	char password[256];
	uint16_t port;
	bool proxy_hostnames;
	socket_t control_sock;
	socket_t udp_sock;
	addr_record_t relay;
	addr_record_t server;
	addr_record_t servers[8];
	int servers_count;
	int server_index;
	unsigned char buffer[520];
	size_t length, offset, expected;
	timestamp_t deadline;
	atomic(int) open_status;
	socks5_udp_phase_t phase;
};

typedef enum socks5_tcp_phase {
	SOCKS5_TCP_CONNECTING, SOCKS5_TCP_GREETING_WRITE, SOCKS5_TCP_GREETING_READ,
	SOCKS5_TCP_AUTH_WRITE, SOCKS5_TCP_AUTH_READ, SOCKS5_TCP_CONNECT_WRITE,
	SOCKS5_TCP_CONNECT_READ, SOCKS5_TCP_CONNECTED, SOCKS5_TCP_FAILED
} socks5_tcp_phase_t;

struct socks5_tcp {
	socks5_t *proxy;
	addr_record_t dst;
	char hostname[256];
	uint16_t port;
	socks5_tcp_phase_t phase;
	unsigned char buffer[520];
	size_t length, offset, expected;
	timestamp_t deadline;
};

socks5_t *socks5_create(const char *host, uint16_t port, const char *username,
                        const char *password, bool proxy_hostnames) {
	if (!host || !*host || strlen(host) >= 256 ||
	    (username && strlen(username) >= 256) || (password && strlen(password) >= 256))
		return NULL;
	socks5_t *proxy = calloc(1, sizeof(*proxy));
	if (!proxy)
		return NULL;
	strcpy(proxy->host, host);
	proxy->port = port;
	proxy->proxy_hostnames = proxy_hostnames;
	if (username) {
		strcpy(proxy->username, username);
		if (password)
			strcpy(proxy->password, password);
	}
	proxy->control_sock = INVALID_SOCKET;
	proxy->udp_sock = INVALID_SOCKET;
	return proxy;
}

void socks5_destroy(socks5_t *proxy) {
	if (!proxy)
		return;
	socks5_close(proxy);
	free(proxy);
}

int socks5_encode_address(const addr_record_t *record, unsigned char *buffer, size_t size) {
	if (record->addr.ss_family == AF_INET && size >= 7) {
		const struct sockaddr_in *addr = (const struct sockaddr_in *)&record->addr;
		buffer[0] = 1;
		memcpy(buffer + 1, &addr->sin_addr, 4);
		memcpy(buffer + 5, &addr->sin_port, 2);
		return 7;
	}
	if (record->addr.ss_family == AF_INET6 && size >= 19) {
		const struct sockaddr_in6 *addr = (const struct sockaddr_in6 *)&record->addr;
		buffer[0] = 4;
		memcpy(buffer + 1, &addr->sin6_addr, 16);
		memcpy(buffer + 17, &addr->sin6_port, 2);
		return 19;
	}
	return -1;
}

int socks5_encode_domain(const char *host, uint16_t port, unsigned char *buffer, size_t size) {
	size_t len = strlen(host);
	if (!len || len > 255 || !port || size < len + 4)
		return -1;
	buffer[0] = 3;
	buffer[1] = (unsigned char)len;
	memcpy(buffer + 2, host, len);
	buffer[len + 2] = (unsigned char)(port >> 8);
	buffer[len + 3] = (unsigned char)port;
	return (int)len + 4;
}

int socks5_decode_address(const unsigned char *buffer, size_t size, addr_record_t *record) {
	memset(record, 0, sizeof(*record));
	record->socktype = SOCK_DGRAM;
	if (size >= 7 && buffer[0] == 1) {
		struct sockaddr_in *addr = (struct sockaddr_in *)&record->addr;
		addr->sin_family = AF_INET;
		memcpy(&addr->sin_addr, buffer + 1, 4);
		memcpy(&addr->sin_port, buffer + 5, 2);
		record->len = sizeof(*addr);
		return 7;
	}
	if (size >= 19 && buffer[0] == 4) {
		struct sockaddr_in6 *addr = (struct sockaddr_in6 *)&record->addr;
		addr->sin6_family = AF_INET6;
		memcpy(&addr->sin6_addr, buffer + 1, 16);
		memcpy(&addr->sin6_port, buffer + 17, 2);
		record->len = sizeof(*addr);
		addr_unmap_inet6_v4mapped((struct sockaddr *)&record->addr, &record->len);
		return 19;
	}
	return -1;
}

static void socks5_udp_write(socks5_t *proxy, socks5_udp_phase_t phase, size_t length) {
	proxy->phase = phase;
	proxy->length = length;
	proxy->offset = 0;
}

static void socks5_udp_read(socks5_t *proxy, socks5_udp_phase_t phase, size_t expected) {
	proxy->phase = phase;
	proxy->offset = 0;
	proxy->expected = expected;
}

static int socks5_udp_start_attempt(socks5_t *proxy) {
	while (proxy->server_index < proxy->servers_count &&
	       current_timestamp() < proxy->deadline) {
		proxy->control_sock = tcp_create_socket(proxy->servers + proxy->server_index);
		if (proxy->control_sock == INVALID_SOCKET) {
			++proxy->server_index;
			continue;
		}
#ifdef SO_NOSIGPIPE
		const sockopt_t enabled = 1;
		if (setsockopt(proxy->control_sock, SOL_SOCKET, SO_NOSIGPIPE,
		               (const char *)&enabled, sizeof(enabled))) {
			closesocket(proxy->control_sock);
			proxy->control_sock = INVALID_SOCKET;
			++proxy->server_index;
			continue;
		}
#endif
		proxy->phase = SOCKS5_UDP_CONNECTING;
		return 0;
	}
	proxy->phase = SOCKS5_UDP_FAILED;
	atomic_store(&proxy->open_status, -1);
	return -1;
}

static int socks5_udp_retry(socks5_t *proxy) {
	if (proxy->control_sock != INVALID_SOCKET) {
		closesocket(proxy->control_sock);
		proxy->control_sock = INVALID_SOCKET;
	}
	++proxy->server_index;
	return socks5_udp_start_attempt(proxy);
}

static int socks5_udp_finish(socks5_t *proxy) {
	unsigned char *buffer = proxy->buffer;
	size_t length = proxy->expected;
	if (buffer[3] == 3) {
		if (proxy->proxy_hostnames)
			return -1;
		size_t host_length = buffer[4];
		char host[256], service[8];
		memcpy(host, buffer + 5, host_length);
		host[host_length] = '\0';
		unsigned int port = (unsigned int)buffer[5 + host_length] * 256 +
		                    buffer[6 + host_length];
		snprintf(service, sizeof(service), "%u", port);
		if (addr_resolve(host, service, SOCK_DGRAM, &proxy->relay, 1) <= 0)
			return -1;
	} else if (socks5_decode_address(buffer + 3, length - 3, &proxy->relay) < 0) {
		return -1;
	}

	uint16_t port = addr_get_port((const struct sockaddr *)&proxy->relay.addr);
	if (!port)
		return -1;
	if (addr_is_any((const struct sockaddr *)&proxy->relay.addr)) {
		proxy->relay = proxy->servers[proxy->server_index];
		proxy->relay.socktype = SOCK_DGRAM;
		addr_set_port((struct sockaddr *)&proxy->relay.addr, port);
	}
	addr_record_t relay = proxy->relay, local;
	if (udp_get_bound_addr(proxy->udp_sock, &local))
		return -1;
	if (local.addr.ss_family == AF_INET6)
		addr_map_inet6_v4mapped(&relay.addr, &relay.len);
	if (connect(proxy->udp_sock, (const struct sockaddr *)&relay.addr, relay.len))
		return -1;

	proxy->server = proxy->servers[proxy->server_index];
	proxy->server.socktype = SOCK_STREAM;
	proxy->phase = SOCKS5_UDP_READY;
	atomic_store(&proxy->open_status, 1);
	return 0;
}

int socks5_open(socks5_t *proxy, const udp_socket_config_t *config) {
	if (proxy->proxy_hostnames && !addr_is_numeric_hostname(proxy->host))
		return -1;
	char service[8];
	snprintf(service, sizeof(service), "%hu", proxy->port);
	proxy->servers_count = addr_resolve(proxy->host, service, SOCK_STREAM, proxy->servers, 8);
	if (proxy->servers_count <= 0)
		return -1;
	if (proxy->servers_count > 8)
		proxy->servers_count = 8;
	proxy->udp_sock = udp_create_socket(config);
	if (proxy->udp_sock == INVALID_SOCKET)
		return -1;
	proxy->server_index = 0;
	proxy->deadline = current_timestamp() + SOCKS5_TIMEOUT;
	atomic_store(&proxy->open_status, 0);
	return socks5_udp_start_attempt(proxy);
}

int socks5_open_status(const socks5_t *proxy) {
	return atomic_load(&proxy->open_status);
}

timestamp_t socks5_open_deadline(const socks5_t *proxy) {
	return proxy->deadline;
}

static void socks5_tcp_write(socks5_tcp_t *session, socks5_tcp_phase_t phase,
                             size_t length) {
	session->phase = phase; session->length = length; session->offset = 0;
}
static void socks5_tcp_read(socks5_tcp_t *session, socks5_tcp_phase_t phase,
                            size_t expected) {
	session->phase = phase; session->offset = 0; session->expected = expected;
}

socks5_tcp_t *socks5_tcp_start(socks5_t *proxy, const addr_record_t *dst,
                               const char *hostname, uint16_t port, socket_t *sock) {
	if (!proxy->server.len || (!dst->len && (!hostname || !*hostname || strlen(hostname) > 255 || !port))) return NULL;
	socks5_tcp_t *session = calloc(1, sizeof(*session));
	if (!session) return NULL;
	*sock = tcp_create_socket(&proxy->server);
	if (*sock == INVALID_SOCKET) {
		free(session);
		return NULL;
	}
#ifdef SO_NOSIGPIPE
	const sockopt_t enabled = 1;
	if (setsockopt(*sock, SOL_SOCKET, SO_NOSIGPIPE, (const char *)&enabled, sizeof(enabled))) {
		closesocket(*sock); *sock = INVALID_SOCKET; free(session); return NULL;
	}
#endif
	session->proxy = proxy;
	if (dst)
		session->dst = *dst;
	if (hostname)
		snprintf(session->hostname, sizeof(session->hostname), "%s", hostname);
	session->port = port;
	session->phase = SOCKS5_TCP_CONNECTING;
	session->deadline = current_timestamp() + SOCKS5_TIMEOUT;
	return session;
}

short socks5_tcp_events(const socks5_tcp_t *session) {
	switch (session->phase) {
	case SOCKS5_TCP_CONNECTING: case SOCKS5_TCP_GREETING_WRITE:
	case SOCKS5_TCP_AUTH_WRITE: case SOCKS5_TCP_CONNECT_WRITE: return POLLOUT;
	case SOCKS5_TCP_GREETING_READ: case SOCKS5_TCP_AUTH_READ:
	case SOCKS5_TCP_CONNECT_READ: return POLLIN;
	default: return 0;
	}
}

timestamp_t socks5_tcp_deadline(const socks5_tcp_t *session) {
	return session->deadline;
}

void socks5_tcp_destroy(socks5_tcp_t *session) {
	free(session);
}

int socks5_tcp_process(socks5_tcp_t *session, socket_t sock, short events) {
	socks5_t *proxy = session->proxy;
	const addr_record_t *dst = &session->dst;
#ifdef MSG_NOSIGNAL
	const int flags = MSG_NOSIGNAL;
#else
	const int flags = 0;
#endif
	if (current_timestamp() >= session->deadline) { session->phase = SOCKS5_TCP_FAILED; return -1; }
	for (;;) {
		if (session->phase == SOCKS5_TCP_CONNECTING) {
			if (!(events & POLLOUT)) return 0;
			int err = 0; socklen_t errlen = sizeof(err);
			if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)&err, &errlen) || err) {
				session->phase = SOCKS5_TCP_FAILED; return -1;
			}
			session->buffer[0] = 5; session->buffer[1] = 1;
			session->buffer[2] = *proxy->username ? 2 : 0;
			socks5_tcp_write(session, SOCKS5_TCP_GREETING_WRITE, 3);
		}
		if (session->phase == SOCKS5_TCP_GREETING_WRITE || session->phase == SOCKS5_TCP_AUTH_WRITE ||
		    session->phase == SOCKS5_TCP_CONNECT_WRITE) {
			if (!(events & POLLOUT)) return 0;
			int n = send(sock, (const char *)session->buffer + session->offset,
			             (int)(session->length - session->offset), flags);
			if (n < 0 && (sockerrno == SEAGAIN || sockerrno == SEWOULDBLOCK || sockerrno == SEINTR)) return 0;
			if (n <= 0) { session->phase = SOCKS5_TCP_FAILED; return -1; }
			session->offset += (size_t)n;
			if (session->offset < session->length) return 0;
			if (session->phase == SOCKS5_TCP_GREETING_WRITE) socks5_tcp_read(session, SOCKS5_TCP_GREETING_READ, 2);
			else if (session->phase == SOCKS5_TCP_AUTH_WRITE) socks5_tcp_read(session, SOCKS5_TCP_AUTH_READ, 2);
			else socks5_tcp_read(session, SOCKS5_TCP_CONNECT_READ, 4);
		}
		if (session->phase == SOCKS5_TCP_GREETING_READ || session->phase == SOCKS5_TCP_AUTH_READ ||
		    session->phase == SOCKS5_TCP_CONNECT_READ) {
			if (!(events & POLLIN)) return 0;
			int n = recv(sock, (char *)session->buffer + session->offset,
			             (int)(session->expected - session->offset), 0);
			if (n < 0 && (sockerrno == SEAGAIN || sockerrno == SEWOULDBLOCK || sockerrno == SEINTR)) return 0;
			if (n <= 0) { session->phase = SOCKS5_TCP_FAILED; return -1; }
			session->offset += (size_t)n;
			if (session->offset < session->expected) return 0;
			if (session->phase == SOCKS5_TCP_GREETING_READ) {
				if (session->buffer[0] != 5 || session->buffer[1] != (*proxy->username ? 2 : 0)) {
					session->phase = SOCKS5_TCP_FAILED; return -1;
				}
				if (*proxy->username) {
					size_t u = strlen(proxy->username), p = strlen(proxy->password);
					session->buffer[0] = 1; session->buffer[1] = (unsigned char)u;
					memcpy(session->buffer + 2, proxy->username, u);
					session->buffer[2 + u] = (unsigned char)p;
					memcpy(session->buffer + 3 + u, proxy->password, p);
					socks5_tcp_write(session, SOCKS5_TCP_AUTH_WRITE, 3 + u + p);
				} else {
					int len = session->hostname[0] ?
					         socks5_encode_domain(session->hostname, session->port,
					                               session->buffer + 3, sizeof(session->buffer) - 3) :
					         socks5_encode_address(dst, session->buffer + 3,
					                               sizeof(session->buffer) - 3);
					if (len < 0) { session->phase = SOCKS5_TCP_FAILED; return -1; }
					session->buffer[0] = 5; session->buffer[1] = 1; session->buffer[2] = 0;
					socks5_tcp_write(session, SOCKS5_TCP_CONNECT_WRITE, (size_t)len + 3);
				}
			} else if (session->phase == SOCKS5_TCP_AUTH_READ) {
				if (session->buffer[0] != 1 || session->buffer[1] != 0) { session->phase = SOCKS5_TCP_FAILED; return -1; }
				int len = session->hostname[0] ?
					         socks5_encode_domain(session->hostname, session->port,
					                               session->buffer + 3, sizeof(session->buffer) - 3) :
					         socks5_encode_address(dst, session->buffer + 3,
					                               sizeof(session->buffer) - 3);
				if (len < 0) { session->phase = SOCKS5_TCP_FAILED; return -1; }
				session->buffer[0] = 5; session->buffer[1] = 1; session->buffer[2] = 0;
				socks5_tcp_write(session, SOCKS5_TCP_CONNECT_WRITE, (size_t)len + 3);
			} else if (session->expected == 4) {
				if (session->buffer[0] != 5 || session->buffer[1] != 0 || session->buffer[2] != 0) { session->phase = SOCKS5_TCP_FAILED; return -1; }
				size_t len = session->buffer[3] == 1 ? 10 : session->buffer[3] == 4 ? 22 : session->buffer[3] == 3 ? 5 : 0;
				if (!len) { session->phase = SOCKS5_TCP_FAILED; return -1; }
				session->expected = len; continue;
			} else if (session->expected == 5 && session->buffer[3] == 3) {
				session->expected = 7 + session->buffer[4]; continue;
			} else { session->phase = SOCKS5_TCP_CONNECTED; return 1; }
		}
	}
}

static short socks5_udp_events(const socks5_t *proxy) {
	switch (proxy->phase) {
	case SOCKS5_UDP_CONNECTING:
	case SOCKS5_UDP_GREETING_WRITE:
	case SOCKS5_UDP_AUTH_WRITE:
	case SOCKS5_UDP_ASSOCIATE_WRITE:
		return POLLOUT;
	case SOCKS5_UDP_GREETING_READ:
	case SOCKS5_UDP_AUTH_READ:
	case SOCKS5_UDP_ASSOCIATE_READ:
		return POLLIN;
	default:
		return 0;
	}
}

int socks5_poll_prepare(socks5_t *proxy, struct pollfd *pfd) {
	pfd->fd = proxy->control_sock != INVALID_SOCKET ? proxy->control_sock : proxy->udp_sock;
	pfd->events = socks5_open_status(proxy) == 1 ? POLLIN : socks5_udp_events(proxy);
	pfd->revents = 0;
	return 1;
}

int socks5_poll_process(socks5_t *proxy, const struct pollfd *pfd) {
	int status = socks5_open_status(proxy);
	if (status < 0)
		return -1;
	if (status == 1)
		return pfd->fd == proxy->control_sock && pfd->revents ? 1 : 0;
	if (pfd->fd != proxy->control_sock)
		return 0;
	if (current_timestamp() >= proxy->deadline)
		return socks5_udp_retry(proxy);

	if (pfd->revents & (POLLERR | POLLHUP | POLLNVAL))
		return socks5_udp_retry(proxy);
	short events = pfd->revents;
	if (!events)
		return 0;

#ifdef MSG_NOSIGNAL
	const int flags = MSG_NOSIGNAL;
#else
	const int flags = 0;
#endif
	for (;;) {
		if (proxy->phase == SOCKS5_UDP_CONNECTING) {
			if (!(events & POLLOUT))
				return 0;
			int err = 0;
			socklen_t errlen = sizeof(err);
			if (getsockopt(proxy->control_sock, SOL_SOCKET, SO_ERROR, (char *)&err, &errlen) || err)
				return socks5_udp_retry(proxy);
			unsigned char method = *proxy->username ? 2 : 0;
			proxy->buffer[0] = 5;
			proxy->buffer[1] = 1;
			proxy->buffer[2] = method;
			socks5_udp_write(proxy, SOCKS5_UDP_GREETING_WRITE, 3);
		}
		if (proxy->phase == SOCKS5_UDP_GREETING_WRITE ||
		    proxy->phase == SOCKS5_UDP_AUTH_WRITE ||
		    proxy->phase == SOCKS5_UDP_ASSOCIATE_WRITE) {
			if (!(events & POLLOUT))
				return 0;
			int n = send(proxy->control_sock, (const char *)proxy->buffer + proxy->offset,
			             (int)(proxy->length - proxy->offset), flags);
			if (n < 0 && (sockerrno == SEAGAIN || sockerrno == SEWOULDBLOCK || sockerrno == SEINTR))
				return 0;
			if (n <= 0)
				return socks5_udp_retry(proxy);
			proxy->offset += (size_t)n;
			if (proxy->offset < proxy->length)
				return 0;
			if (proxy->phase == SOCKS5_UDP_GREETING_WRITE)
				socks5_udp_read(proxy, SOCKS5_UDP_GREETING_READ, 2);
			else if (proxy->phase == SOCKS5_UDP_AUTH_WRITE)
				socks5_udp_read(proxy, SOCKS5_UDP_AUTH_READ, 2);
			else
				socks5_udp_read(proxy, SOCKS5_UDP_ASSOCIATE_READ, 4);
		}
		if (proxy->phase == SOCKS5_UDP_GREETING_READ ||
		    proxy->phase == SOCKS5_UDP_AUTH_READ ||
		    proxy->phase == SOCKS5_UDP_ASSOCIATE_READ) {
			if (!(events & POLLIN))
				return 0;
			int n = recv(proxy->control_sock, (char *)proxy->buffer + proxy->offset,
			             (int)(proxy->expected - proxy->offset), 0);
			if (n < 0 && (sockerrno == SEAGAIN || sockerrno == SEWOULDBLOCK || sockerrno == SEINTR))
				return 0;
			if (n <= 0)
				return socks5_udp_retry(proxy);
			proxy->offset += (size_t)n;
			if (proxy->offset < proxy->expected)
				return 0;

			if (proxy->phase == SOCKS5_UDP_GREETING_READ) {
				if (proxy->buffer[0] != 5 ||
				    proxy->buffer[1] != (*proxy->username ? 2 : 0))
					return socks5_udp_retry(proxy);
				if (*proxy->username) {
					size_t u = strlen(proxy->username), p = strlen(proxy->password);
					proxy->buffer[0] = 1;
					proxy->buffer[1] = (unsigned char)u;
					memcpy(proxy->buffer + 2, proxy->username, u);
					proxy->buffer[2 + u] = (unsigned char)p;
					memcpy(proxy->buffer + 3 + u, proxy->password, p);
					socks5_udp_write(proxy, SOCKS5_UDP_AUTH_WRITE, 3 + u + p);
				} else {
					const unsigned char request[] = {5, 3, 0, 1, 0, 0, 0, 0, 0, 0};
					memcpy(proxy->buffer, request, sizeof(request));
					socks5_udp_write(proxy, SOCKS5_UDP_ASSOCIATE_WRITE, sizeof(request));
				}
			} else if (proxy->phase == SOCKS5_UDP_AUTH_READ) {
				if (proxy->buffer[0] != 1 || proxy->buffer[1] != 0)
					return socks5_udp_retry(proxy);
				const unsigned char request[] = {5, 3, 0, 1, 0, 0, 0, 0, 0, 0};
				memcpy(proxy->buffer, request, sizeof(request));
				socks5_udp_write(proxy, SOCKS5_UDP_ASSOCIATE_WRITE, sizeof(request));
			} else if (proxy->offset == 4) {
				if (proxy->buffer[0] != 5 || proxy->buffer[1] != 0 || proxy->buffer[2] != 0)
					return socks5_udp_retry(proxy);
				if (proxy->buffer[3] == 1)
					proxy->expected = 10;
				else if (proxy->buffer[3] == 4)
					proxy->expected = 22;
				else if (proxy->buffer[3] == 3)
					proxy->expected = 5;
				else
					return socks5_udp_retry(proxy);
				if (proxy->offset < proxy->expected)
					continue;
			}
		}
		if (proxy->phase == SOCKS5_UDP_ASSOCIATE_READ) {
			if (proxy->expected == 5 && proxy->buffer[3] == 3 && proxy->offset == 5) {
				if (!(events & POLLIN))
					return 0;
				int n = recv(proxy->control_sock, (char *)proxy->buffer + proxy->offset,
				             (int)(proxy->expected - proxy->offset), 0);
				if (n < 0 && (sockerrno == SEAGAIN || sockerrno == SEWOULDBLOCK || sockerrno == SEINTR))
					return 0;
				if (n <= 0)
					return socks5_udp_retry(proxy);
				proxy->offset += (size_t)n;
				if (proxy->offset < proxy->expected)
					return 0;
				if (!proxy->buffer[4])
					return socks5_udp_retry(proxy);
				proxy->expected = 7 + proxy->buffer[4];
				continue;
			}
			if (proxy->offset < proxy->expected)
				return 0;
			if (socks5_udp_finish(proxy))
				return socks5_udp_retry(proxy);
			return 0;
		}
	}
}

socket_t socks5_udp_socket(socks5_t *proxy) {
	return proxy->udp_sock;
}

bool socks5_proxy_hostnames(const socks5_t *proxy) {
	return proxy->proxy_hostnames;
}
int socks5_get_server(socks5_t *proxy, addr_record_t *server) {
	if (!proxy->server.len)
		return -1;
	*server = proxy->server;
	return 0;
}

void socks5_close(socks5_t *proxy) {
	if (proxy->control_sock != INVALID_SOCKET) {
		closesocket(proxy->control_sock);
		proxy->control_sock = INVALID_SOCKET;
	}
	if (proxy->udp_sock != INVALID_SOCKET) {
		closesocket(proxy->udp_sock);
		proxy->udp_sock = INVALID_SOCKET;
	}
}

static int socks5_send_to(socks5_t *proxy, const addr_record_t *dst, const char *host,
                         uint16_t port, const char *data, size_t size) {
	if (proxy->control_sock == INVALID_SOCKET || proxy->udp_sock == INVALID_SOCKET ||
	    (!host && (!dst || dst->socktype != SOCK_DGRAM)))
		return -1;
	unsigned char header[SOCKS5_MAX_HEADER] = {0};
	int length = host ? socks5_encode_domain(host, port, header + 3, sizeof(header) - 3)
	                  : socks5_encode_address(dst, header + 3, sizeof(header) - 3);
	if (length < 0)
		return -1;
	size_t header_size = (size_t)length + 3;
	if (size > SOCKS5_MAX_DATAGRAM - header_size)
		return -SEMSGSIZE;

	unsigned char stack[4096 + SOCKS5_MAX_HEADER];
	unsigned char *packet = stack;
	if (size + header_size > sizeof(stack)) {
		packet = malloc(size + header_size);
		if (!packet)
			return -1;
	}
	memcpy(packet, header, header_size);
	if (size)
		memcpy(packet + header_size, data, size);
	int ret = send(proxy->udp_sock, (const char *)packet, (int)(size + header_size), 0);
	if (ret < 0)
		ret = -sockerrno;
	else if ((size_t)ret == size + header_size)
		ret = (int)size;
	else
		ret = -1;
	if (packet != stack)
		free(packet);
	return ret;
}

int socks5_send(socks5_t *proxy, const addr_record_t *dst, const char *data, size_t size) {
	return socks5_send_to(proxy, dst, NULL, 0, data, size);
}

int socks5_send_domain(socks5_t *proxy, const char *host, uint16_t port, const char *data,
                      size_t size) {
	return socks5_send_to(proxy, NULL, host, port, data, size);
}

int socks5_recv(socks5_t *proxy, char *buffer, size_t size, addr_record_t *src) {
	unsigned char packet[4096 + SOCKS5_MAX_HEADER + 1];
	addr_record_t outer;
	int ret = udp_recvfrom(proxy->udp_sock, (char *)packet, sizeof(packet), &outer);
	if (ret < 0) {
		int err = sockerrno;
		return err == SEMSGSIZE ? 0 : -err;
	}
	if (ret < 10 || (size_t)ret == sizeof(packet) ||
	    !addr_record_is_equal(&outer, &proxy->relay, true) ||
	    packet[0] || packet[1] || packet[2])
		return 0;

	int length = socks5_decode_address(packet + 3, (size_t)ret - 3, src);
	if (length < 0 || ret <= length + 3 || (size_t)(ret - length - 3) > size)
		return 0;
	ret -= length + 3;
	memcpy(buffer, packet + length + 3, (size_t)ret);
	return ret;
}
