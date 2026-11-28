/**
 * Copyright (c) 2020 Paul-Louis Ageneau
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

#include "agent_transport.h"
#include "ice.h"

#include <string.h>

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
	if (conn_transport_resolve_hostnames(agent) && !addr_is_numeric_hostname(host)) {
		if (!*host || strlen(host) > 255)
			return -1;
		memset(records, 0, sizeof(*records));
		records->socktype = SOCK_DGRAM;
		return 1;
	}
	return addr_resolve(host, service, SOCK_DGRAM, records, count);
}

int agent_transport_send_entry(juice_agent_t *agent, const agent_stun_entry_t *entry,
                               const char *data, size_t size, int ds) {
	if (entry->destination_hostname && !entry->record.len)
		return conn_send_domain(agent, entry->destination_hostname, entry->destination_port,
		                             data, size);
	return conn_send(agent, &entry->record, data, size, ds);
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
