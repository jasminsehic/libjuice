/**
 * Copyright (c) 2020 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "socks5.h"

#include <string.h>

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
