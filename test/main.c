/**
 * Copyright (c) 2020 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "juice/juice.h"

#include <stdio.h>

int test_crc32(void);
int test_base64(void);
int test_stun(void);
int test_remote_description_early_stun(void);
int test_connectivity(void);
int test_thread(void);
int test_mux(void);
int test_notrickle(void);
int test_gathering(void);
int test_turn(void);
int test_conflict(void);
int test_bind(void);
int test_ufrag(void);
int test_stun_unhandled(void);
int test_stun_unhandled_multiple(void);
int test_stun_unhandled_no_host(void);
int test_stun_unhandled_unhandle(void);
int test_tcp(void);
int test_socks5_tcp(void);
int test_tcp_bad_candidate(void);
int test_socks5_udp(void);

#ifndef NO_SERVER
int test_server(void);
#endif

#include "thread.h"

#include <stdlib.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#endif

static atomic(bool) watchdog_stop = false;
static atomic(int) watchdog_test = -1;
static atomic(int) watchdog_remaining = 0;

static const char *watchdog_test_names[] = {
	"CRC32", "base64", "STUN parsing", "candidate gathering", "early STUN",
	"connectivity", "thread-mode connectivity", "MUX connectivity",
	"non-trickled connectivity", "role conflict", "bind address", "ufrag",
	"SOCKS5 UDP", "SOCKS5 ICE-TCP", "ICE-TCP", "ICE-TCP bad candidate",
	"unhandled STUN", "multiple unhandled STUN", "unhandled STUN unhandle",
	"no-host unhandled STUN", "server"
};

static void watchdog_sleep(void) {
#ifdef _WIN32
	Sleep(100);
#else
	struct timespec ts = {0, 100000000};
	nanosleep(&ts, NULL);
#endif
}

static thread_return_t THREAD_CALL test_watchdog_run(void *arg) {
	(void)arg;
	while (!atomic_load(&watchdog_stop)) {
		watchdog_sleep();
		int test = atomic_load(&watchdog_test);
		if (test < 0)
			continue;
		int remaining = atomic_load(&watchdog_remaining);
		if (remaining > 0) {
			atomic_store(&watchdog_remaining, remaining - 1);
			continue;
		}
		fprintf(stderr, "Test timed out: %s\n", watchdog_test_names[test]);
		fflush(stderr);
		exit(-1);
	}
	return (thread_return_t)0;
}

#define RUN_TEST(id, label, call, error_code, failure)                                             \
	do {                                                                                       \
		printf("\nRunning %s test...\n", label);                                            \
		atomic_store(&watchdog_test, id);                                                        \
		atomic_store(&watchdog_remaining, 1800);                                                 \
		int test_result = (call);                                                                \
		atomic_store(&watchdog_test, -1);                                                        \
		if (test_result) {                                                                       \
			fprintf(stderr, "%s\n", failure);                                                \
			return error_code;                                                                   \
		}                                                                                        \
	} while (0)

int main(int argc, char **argv) {
	(void)argc;
	(void)argv;
	setvbuf(stdout, NULL, _IONBF, 0);
	juice_set_log_level(JUICE_LOG_LEVEL_WARN);

	thread_t watchdog;
	if (thread_init(&watchdog, test_watchdog_run, NULL))
		return -1;

	RUN_TEST(0, "CRC32 implementation", test_crc32(), -2, "CRC32 implementation test failed");
	RUN_TEST(1, "base64 implementation", test_base64(), -2, "base64 implementation test failed");
	RUN_TEST(2, "STUN parsing implementation", test_stun(), -3, "STUN parsing implementation test failed");
	RUN_TEST(3, "candidates gathering", test_gathering(), -1, "Candidates gathering test failed");
	RUN_TEST(4, "early STUN / late remote SDP", test_remote_description_early_stun(), -1,
	         "Early STUN / late remote SDP test failed");
	RUN_TEST(5, "connectivity", test_connectivity(), -1, "Connectivity test failed");
	RUN_TEST(6, "thread-mode connectivity", test_thread(), -1, "Thread-mode connectivity test failed");
	RUN_TEST(7, "mux-mode connectivity", test_mux(), -1, "Mux-mode connectivity test failed");
	RUN_TEST(8, "non-trickled connectivity", test_notrickle(), -1, "Non-trickled connectivity test failed");
	RUN_TEST(9, "connectivity with role conflict", test_conflict(), -1,
	         "Connectivity test with role conflict failed");
	RUN_TEST(10, "connectivity with bind address", test_bind(), -1,
	         "Connectivity test with bind address failed");
	RUN_TEST(11, "ufrag", test_ufrag(), -1, "Ufrag test failed");
	RUN_TEST(12, "SOCKS5 UDP proxy", test_socks5_udp(), -1, "SOCKS5 UDP proxy test failed");
	RUN_TEST(13, "SOCKS5 ICE-TCP", test_socks5_tcp(), -2, "SOCKS5 ICE-TCP test failed");
	RUN_TEST(14, "TCP", test_tcp(), -2, "TCP test failed");
	RUN_TEST(15, "TCP bad candidate", test_tcp_bad_candidate(), -2, "TCP bad candidate test failed");

#ifndef _WIN32
	RUN_TEST(16, "unhandled STUN message", test_stun_unhandled(), -1,
	         "Unhandled STUN message test failed");
	RUN_TEST(17, "multiple unhandled STUN messages", test_stun_unhandled_multiple(), -1,
	         "Multiple unhandled STUN message test failed");
	RUN_TEST(18, "unhandled STUN unhandle", test_stun_unhandled_unhandle(), -1,
	         "Unhandled STUN unhandle test failed");
	RUN_TEST(19, "no-host unhandled STUN", test_stun_unhandled_no_host(), -1,
	         "No-host unhandled STUN test failed");
#endif

#ifndef NO_SERVER
	RUN_TEST(20, "server", test_server(), -1, "Server test failed");
#endif

	atomic_store(&watchdog_stop, true);
	thread_join(watchdog, NULL);
	return 0;
}
