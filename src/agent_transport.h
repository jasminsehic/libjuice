/**
 * Copyright (c) 2020 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#ifndef JUICE_AGENT_TRANSPORT_H
#define JUICE_AGENT_TRANSPORT_H

#include "agent.h"

#include <stdbool.h>
#include <stddef.h>

bool agent_transport_has_nonnumeric_server_hostnames(const juice_config_t *config);
int agent_transport_resolve_server(juice_agent_t *agent, const char *host, const char *service,
                               addr_record_t *records, size_t count);
int agent_transport_send_entry(juice_agent_t *agent, const agent_stun_entry_t *entry,
                           const char *data, size_t size, int ds);
bool agent_transport_pin_server(juice_agent_t *agent, agent_stun_entry_t *entry,
                            const addr_record_t *src, const addr_record_t *relayed);
bool agent_transport_pin_candidate(juice_agent_t *agent, agent_stun_entry_t *entry,
                               const addr_record_t *src);

#endif
