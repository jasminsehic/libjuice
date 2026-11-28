/**
 * Copyright (c) 2020 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifndef JUICE_TRANSPORT_EVENT_H
#define JUICE_TRANSPORT_EVENT_H

#include "socket.h"

typedef enum transport_event_flag {
	TRANSPORT_EVENT_READ = 1 << 0,
	TRANSPORT_EVENT_WRITE = 1 << 1,
	TRANSPORT_EVENT_ERROR = 1 << 2
} transport_event_flag_t;

typedef struct transport_event {
	socket_t socket;
	unsigned int interests;
	unsigned int ready;
} transport_event_t;

#endif
