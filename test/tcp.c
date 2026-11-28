/**
 * Copyright (c) 2020 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "juice/juice.h"

#include "stun.h"
#include "tcp.h"
#include "thread.h"
#include "timestamp.h"
#include "udp.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
static void sleep(unsigned int secs) { Sleep(secs * 1000); }
#else
#include <unistd.h> // for sleep
#endif

#define STUN_WRITE_BUFFER_SIZE 150
#define ICE_PWD "pw01234567890123456789"

atomic(bool) local_gathered_ice_tcp_candidate = false;

static void on_candidate(juice_agent_t *agent, const char *sdp, void *user_ptr) {
	if (strstr(sdp, "9 typ host tcptype active")) {
		atomic_store(&local_gathered_ice_tcp_candidate, true);
	}
}

static void on_state_changed(juice_agent_t *agent, juice_state_t state, void *user_ptr) {
	printf("State: %s\n", juice_state_to_string(state));
}

socket_t start_ice_tcp_server(int ice_tcp_server_port) {
	socket_t server_socket = socket(AF_INET, SOCK_STREAM, 0);
	if (server_socket == INVALID_SOCKET)
		return INVALID_SOCKET;

	struct sockaddr_in server_sockaddr;
	memset(&server_sockaddr, 0, sizeof(server_sockaddr));
	server_sockaddr.sin_family = AF_INET;
	server_sockaddr.sin_addr.s_addr = htonl(INADDR_ANY);
	server_sockaddr.sin_port = htons(ice_tcp_server_port);

	if ((bind(server_socket, (const struct sockaddr *)&server_sockaddr, sizeof(server_sockaddr))) !=
	    0)
		goto error;

	if (listen(server_socket, 1) != 0)
		goto error;

	return server_socket;

error:
	closesocket(server_socket);
	return INVALID_SOCKET;
}

void run_passive_ice_tcp(socket_t server_socket) {
	socket_t client_socket = accept(server_socket, NULL, NULL);
	if(client_socket == INVALID_SOCKET)
		return;

	tcp_ice_read_context_t read_context;
	memset(&read_context, 0, sizeof(read_context));

	tcp_ice_write_context_t write_context;
	memset(&write_context, 0, sizeof(write_context));

	for (int i = 0; i < 2;) {
		int len;
		if ((len = _juice_tcp_ice_read(client_socket, &read_context)) <= 0)
			return;

		stun_message_t msg;
		memset(&msg, 0, sizeof(msg));

		if (_juice_stun_read(read_context.buffer, len, &msg) < 0)
			return;

		if (msg.msg_class != STUN_CLASS_REQUEST)
			continue;

		msg.msg_class = STUN_CLASS_RESP_SUCCESS;
		msg.msg_method = STUN_METHOD_BINDING;
		msg.priority = 0;
		msg.has_ice_controlling = false;

		char buffer[STUN_WRITE_BUFFER_SIZE];
		if ((len = _juice_stun_write(buffer, STUN_WRITE_BUFFER_SIZE, &msg, ICE_PWD)) < 0)
			return;

		if (_juice_tcp_ice_write(client_socket, buffer, len, &write_context) < 0)
			return;

		i++;
	}

	closesocket(server_socket);
}


typedef struct tcp_proxy_fixture {
	socket_t listener;
	socket_t relay;
	socket_t udp_control;
	socket_t tunnel;
	atomic(bool) ready;
	atomic(bool) connected;
	atomic(bool) stop;
	thread_t thread;
	uint16_t target_port;
} tcp_proxy_fixture_t;

static int proxy_read(socket_t sock, unsigned char *buffer, size_t size) {
	timestamp_t deadline = current_timestamp() + 5000;
	while (size) {
		timediff_t left = deadline - current_timestamp();
		if (left <= 0) return -1;
		struct pollfd pfd = {sock, POLLIN, 0};
		if (poll(&pfd, 1, (int)left) <= 0 || !(pfd.revents & POLLIN)) return -1;
		int n = recv(sock, (char *)buffer, (int)size, 0);
		if (n <= 0) return -1;
		buffer += n; size -= (size_t)n;
	}
	return 0;
}

static int proxy_write(socket_t sock, const unsigned char *buffer, size_t size) {
	timestamp_t deadline = current_timestamp() + 5000;
	while (size) {
		timediff_t left = deadline - current_timestamp();
		if (left <= 0) return -1;
		struct pollfd pfd = {sock, POLLOUT, 0};
		if (poll(&pfd, 1, (int)left) <= 0 || !(pfd.revents & POLLOUT)) return -1;
#ifdef MSG_NOSIGNAL
		int flags = MSG_NOSIGNAL;
#else
		int flags = 0;
#endif
		int n = send(sock, (const char *)buffer, (int)size, flags);
		if (n <= 0) return -1;
		buffer += n; size -= (size_t)n;
	}
	return 0;
}

static int tcp_proxy_negotiate(socket_t sock) {
	unsigned char greeting[3], response[2];
	if (proxy_read(sock, greeting, sizeof(greeting)) || greeting[0] != 5 ||
	    greeting[1] != 1 || greeting[2] != 2)
		return -1;
	response[0] = 5; response[1] = 2;
	if (proxy_write(sock, response, 2))
		return -1;
	const unsigned char expected[] = {1, 4, 'u', 's', 'e', 'r', 4, 'p', 'a', 's', 's'};
	unsigned char auth[sizeof(expected)];
	if (proxy_read(sock, auth, sizeof(auth)) || memcmp(auth, expected, sizeof(expected)))
		return -1;
	response[0] = 1; response[1] = 0;
	return proxy_write(sock, response, 2);
}

static socket_t tcp_proxy_accept(tcp_proxy_fixture_t *fixture) {
	while (!atomic_load(&fixture->stop)) {
		struct pollfd pfd = {fixture->listener, POLLIN, 0};
		if (poll(&pfd, 1, 50) > 0)
			return accept(fixture->listener, NULL, NULL);
	}
	return INVALID_SOCKET;
}

static thread_return_t THREAD_CALL tcp_proxy_run(void *arg) {
	tcp_proxy_fixture_t *fixture = arg;
	socket_t control = tcp_proxy_accept(fixture);
	if (control == INVALID_SOCKET || tcp_proxy_negotiate(control))
		goto done;
	unsigned char request[10], reply[10] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 0};
	if (proxy_read(control, request, sizeof(request)) || request[0] != 5 ||
	    request[1] != 3 || request[2] != 0)
		goto done;
	uint16_t relay_port = udp_get_port(fixture->relay);
	reply[8] = (unsigned char)(relay_port >> 8);
	reply[9] = (unsigned char)relay_port;
	if (proxy_write(control, reply, sizeof(reply)))
		goto done;
	fixture->udp_control = control;
	atomic_store(&fixture->ready, true);

	socket_t client = tcp_proxy_accept(fixture);
	if (client == INVALID_SOCKET || tcp_proxy_negotiate(client))
		goto done;
	uint16_t target_port;
	if (proxy_read(client, request, sizeof(request)))
		goto done;
	memcpy(&target_port, request + 8, sizeof(target_port));
	if (request[0] != 5 || request[1] != 1 || request[2] != 0 || request[3] != 1 ||
	    ntohs(target_port) != fixture->target_port)
		goto done;

	struct sockaddr_in target_addr = {0};
	target_addr.sin_family = AF_INET;
	memcpy(&target_addr.sin_addr, request + 4, 4);
	memcpy(&target_addr.sin_port, request + 8, 2);
	fixture->tunnel = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	if (fixture->tunnel == INVALID_SOCKET ||
	    connect(fixture->tunnel, (const struct sockaddr *)&target_addr, sizeof(target_addr)))
		goto done;
	if (proxy_write(client, reply, sizeof(reply)))
		goto done;
	atomic_store(&fixture->connected, true);

	while (!atomic_load(&fixture->stop)) {
		struct pollfd pfds[2] = {{client, POLLIN, 0}, {fixture->tunnel, POLLIN, 0}};
		if (poll(pfds, 2, 50) < 0) break;
		for (int i = 0; i < 2; ++i) {
			if (pfds[i].revents & (POLLERR | POLLNVAL)) goto relay_done;
			if (pfds[i].revents & POLLIN) {
				unsigned char buffer[2048];
				int n = recv(pfds[i].fd, (char *)buffer, sizeof(buffer), 0);
				if (n <= 0 || proxy_write(pfds[1 - i].fd, buffer, (size_t)n))
					goto relay_done;
			}
			if ((pfds[i].revents & POLLHUP) && !(pfds[i].revents & POLLIN)) goto relay_done;
		}
	}
relay_done:
	closesocket(client);
done:
	if (fixture->tunnel != INVALID_SOCKET) closesocket(fixture->tunnel);
	while (control != INVALID_SOCKET && !atomic_load(&fixture->stop)) {
		struct pollfd pfd = {control, POLLIN, 0};
		if (poll(&pfd, 1, 50) > 0 && pfd.revents)
			break;
	}
	if (control != INVALID_SOCKET) closesocket(control);
	return (thread_return_t)0;
}

static atomic(bool) tcp_socks5_received = false;

static void on_tcp_socks5_recv(juice_agent_t *agent, const char *data, size_t size, void *user_ptr) {
	(void)agent;
	(void)user_ptr;
	if (size == 5 && memcmp(data, "reply", 5) == 0)
		atomic_store(&tcp_socks5_received, true);
}

static thread_return_t THREAD_CALL tcp_passive_run(void *arg) {
	socket_t server = *(socket_t *)arg;
	socket_t client = accept(server, NULL, NULL);
	if (client == INVALID_SOCKET)
		goto done;

	tcp_ice_read_context_t read_context = {0};
	tcp_ice_write_context_t write_context = {0};
	for (;;) {
		int len = _juice_tcp_ice_read(client, &read_context);
		if (len <= 0)
			break;
		if (len == 4 && memcmp(read_context.buffer, "test", 4) == 0) {
			_juice_tcp_ice_write(client, "reply", 5, &write_context);
			break;
		}

		stun_message_t msg = {0};
		if (_juice_stun_read(read_context.buffer, len, &msg) < 0 ||
		    msg.msg_class != STUN_CLASS_REQUEST)
			continue;
		msg.msg_class = STUN_CLASS_RESP_SUCCESS;
		msg.msg_method = STUN_METHOD_BINDING;
		msg.priority = 0;
		msg.has_ice_controlling = false;
		char buffer[STUN_WRITE_BUFFER_SIZE];
		len = _juice_stun_write(buffer, sizeof(buffer), &msg, ICE_PWD);
		if (len < 0 || _juice_tcp_ice_write(client, buffer, (size_t)len, &write_context) < 0)
			break;
	}
	closesocket(client);
done:
	closesocket(server);
	return (thread_return_t)0;
}

int test_socks5_tcp(void) {
	atomic_store(&local_gathered_ice_tcp_candidate, false);
	juice_config_t config = {0};
	config.cb_candidate = on_candidate;
	config.cb_recv = on_tcp_socks5_recv;
	atomic_store(&tcp_socks5_received, false);
	juice_agent_t *agent = juice_create(&config);
	if (!agent) return -1;

	socket_t server = start_ice_tcp_server(0);
	if (server == INVALID_SOCKET) { juice_destroy(agent); return -1; }
	struct sockaddr_in server_addr = {0};
	socklen_t server_len = sizeof(server_addr);
	if (getsockname(server, (struct sockaddr *)&server_addr, &server_len)) {
		closesocket(server); juice_destroy(agent); return -1;
	}

	tcp_proxy_fixture_t fixture = {0};
	fixture.listener = fixture.relay = fixture.udp_control = fixture.tunnel = INVALID_SOCKET;
	fixture.target_port = ntohs(server_addr.sin_port);
	udp_socket_config_t udp_config = {"127.0.0.1", 0, 0};
	fixture.relay = udp_create_socket(&udp_config);
	fixture.listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
	struct sockaddr_in proxy_addr = {0};
	proxy_addr.sin_family = AF_INET;
	proxy_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	socklen_t proxy_len = sizeof(proxy_addr);
	int ret = -1;
	if (fixture.relay == INVALID_SOCKET || fixture.listener == INVALID_SOCKET ||
	    bind(fixture.listener, (const struct sockaddr *)&proxy_addr, sizeof(proxy_addr)) ||
	    getsockname(fixture.listener, (struct sockaddr *)&proxy_addr, &proxy_len) ||
	    listen(fixture.listener, 2))
		goto done;

	if (juice_set_local_ice_attributes(agent, "ufrag", ICE_PWD) ||
	    juice_set_ice_tcp_mode(agent, JUICE_ICE_TCP_MODE_ACTIVE))
		goto done;
	juice_socks5_proxy_t proxy = {"127.0.0.1", ntohs(proxy_addr.sin_port), "user", "pass", false};
	if (juice_set_socks5_proxy(agent, &proxy))
		goto done;

	char sdp[JUICE_MAX_SDP_STRING_LEN];
	snprintf(sdp, sizeof(sdp),
	         "a=ice-ufrag:remote\r\n"
	         "a=ice-pwd:%s\r\n"
	         "a=candidate:1 1 TCP 2122316799 127.0.0.1 %hu typ host tcptype passive\r\n",
	         ICE_PWD, ntohs(server_addr.sin_port));
	if (juice_set_remote_description(agent, sdp) ||
	    thread_init(&fixture.thread, tcp_proxy_run, &fixture))
		goto done;
	if (juice_gather_candidates(agent))
		goto stop_thread;
	timestamp_t ready_deadline = current_timestamp() + 5000;
	while (!atomic_load(&fixture.ready) && current_timestamp() < ready_deadline)
		sleep(1);
	if (!atomic_load(&fixture.ready))
		goto stop_thread;

	if (juice_get_local_description(agent, sdp, sizeof(sdp)) ||
	    !strstr(sdp, "typ host tcptype active") ||
	    !atomic_load(&local_gathered_ice_tcp_candidate))
		goto stop_thread;

	timestamp_t connect_deadline = current_timestamp() + 5000;
	while (!atomic_load(&fixture.connected) && current_timestamp() < connect_deadline)
		sleep(1);
	if (!atomic_load(&fixture.connected))
		goto stop_thread;

	thread_t passive;
	if (thread_init(&passive, tcp_passive_run, &server))
		goto stop_thread;
	timestamp_t deadline = current_timestamp() + 10000;
	while (juice_get_state(agent) != JUICE_STATE_COMPLETED &&
	       juice_get_state(agent) != JUICE_STATE_CONNECTED && current_timestamp() < deadline)
		sleep(1);
	if ((juice_get_state(agent) == JUICE_STATE_CONNECTED ||
	     juice_get_state(agent) == JUICE_STATE_COMPLETED) && juice_send(agent, "test", 4) == JUICE_ERR_SUCCESS) {
		timestamp_t recv_deadline = current_timestamp() + 5000;
		while (!atomic_load(&tcp_socks5_received) && current_timestamp() < recv_deadline)
			sleep(1);
		if (atomic_load(&tcp_socks5_received))
			ret = 0;
	}
	juice_destroy(agent);
	agent = NULL;
	thread_join(passive, NULL);
	server = INVALID_SOCKET;

stop_thread:
	atomic_store(&fixture.stop, true);
	thread_join(fixture.thread, NULL);
done:
	juice_destroy(agent);
	if (server != INVALID_SOCKET) closesocket(server);
	if (fixture.listener != INVALID_SOCKET) closesocket(fixture.listener);
	if (fixture.relay != INVALID_SOCKET) closesocket(fixture.relay);
	return ret;
}

int test_tcp() {
	atomic_store(&local_gathered_ice_tcp_candidate, false);
	juice_config_t config;
	memset(&config, 0, sizeof(config));

	config.cb_state_changed = on_state_changed;
	config.cb_candidate = on_candidate;

	juice_agent_t *agent = juice_create(&config);
	if (juice_set_local_ice_attributes(agent, "ufrag", "pw01234567890123456789")) {
		printf("Failure\n");
		return -1;
	}

	if (juice_set_ice_tcp_mode(agent, JUICE_ICE_TCP_MODE_ACTIVE)) {
		printf("Failure\n");
		return -1;
	}

	srand((unsigned int)time(NULL));
	int ice_tcp_server_port = (rand() % (6000 - 5000 + 1)) + 5000;
	socket_t server_socket = start_ice_tcp_server(ice_tcp_server_port);
	if (server_socket == INVALID_SOCKET) {
		printf("Failure\n");
		return -1;
	}

	char sdp[JUICE_MAX_SDP_STRING_LEN];
	juice_get_local_description(agent, sdp, JUICE_MAX_SDP_STRING_LEN);

	snprintf(sdp, JUICE_MAX_SDP_STRING_LEN,
	         "a=ice-ufrag:ufrag\r\n"
	         "a=ice-pwd:%s\r\n"
	         "a=candidate:1 1 TCP 2122316799 127.0.0.1 %d typ host tcptype passive\r\n"
	         "a=candidate:2 1 TCP 3122316799 127.0.0.1 %d typ host tcptype so\r\n"
	         "a=candidate:3 1 TCP 4122316799 127.0.0.1 9 typ host tcptype active\r\n",
	         ICE_PWD, ice_tcp_server_port + 2, ice_tcp_server_port);

	juice_set_remote_description(agent, sdp);
	juice_gather_candidates(agent);

	run_passive_ice_tcp(server_socket);
	sleep(2);

	bool success = juice_get_state(agent) == JUICE_STATE_COMPLETED &&
	               atomic_load(&local_gathered_ice_tcp_candidate);

	// Agent destroy
	juice_destroy(agent);

	if (success) {
		printf("Success\n");
		return 0;
	} else {
		printf("Failure\n");
		return -1;
	}
}

static juice_agent_t *agent1;
static juice_agent_t *agent2;

static void on_candidate_bad_tcp_1(juice_agent_t *agent, const char *sdp, void *user_ptr) {
	juice_add_remote_candidate(agent2, sdp);
}

static void on_candidate_bad_tcp_2(juice_agent_t *agent, const char *sdp, void *user_ptr) {
	juice_add_remote_candidate(agent1, sdp);
}

int test_tcp_bad_candidate() {
	juice_config_t config1;
	memset(&config1, 0, sizeof(config1));

	config1.cb_candidate = on_candidate_bad_tcp_1;
	config1.user_ptr = NULL;

	agent1 = juice_create(&config1);

	juice_config_t config2;
	memset(&config2, 0, sizeof(config2));

	config1.cb_candidate = on_candidate_bad_tcp_2;
	config2.user_ptr = NULL;

	agent2 = juice_create(&config2);

	if (juice_set_ice_tcp_mode(agent1, JUICE_ICE_TCP_MODE_ACTIVE) || juice_set_ice_tcp_mode(agent2, JUICE_ICE_TCP_MODE_ACTIVE)) {
		printf("Failure\n");
		return -1;
	}

	char sdp1[JUICE_MAX_SDP_STRING_LEN];
	juice_get_local_description(agent1, sdp1, JUICE_MAX_SDP_STRING_LEN);
	juice_set_remote_description(agent2, sdp1);

	char sdp2[JUICE_MAX_SDP_STRING_LEN];
	juice_get_local_description(agent2, sdp2, JUICE_MAX_SDP_STRING_LEN);
	juice_set_remote_description(agent1, sdp2);

	// Candidate that doesn't exist
	juice_add_remote_candidate(agent1, "a=candidate:1 1 TCP 2122316799 127.0.0.1 1337 typ host tcptype passive");

	juice_gather_candidates(agent1);
	sleep(2);

	juice_gather_candidates(agent2);
	sleep(2);

	bool success = (juice_get_state(agent1) == JUICE_STATE_COMPLETED && juice_get_state(agent2) == JUICE_STATE_COMPLETED);

	juice_destroy(agent1);
	juice_destroy(agent2);

	if (success) {
		printf("Success\n");
		return 0;
	} else {
		printf("Failure\n");
		return -1;
	}
}

