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

void socks5_close(socks5_t *proxy);
int socks5_encode_address(const addr_record_t *record, unsigned char *buffer, size_t size);

#endif
