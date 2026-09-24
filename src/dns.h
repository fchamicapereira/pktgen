#pragma once

#include "types.h"

#include <rte_byteorder.h>

#include <cstdint>

// DNS mode (--dns-mode): every flow is a {client, server} pair, and a DNS response -- resolver to
// client, asking for one of the watched domains, answering with the server -- announces the pair
// before its data means anything to the NF under test. See README.md.
//
// Nothing here runs per packet except dns_modify_packet(), which is one memcpy of a message built
// in advance: the patterns are read once, and every flow's whole response is (re)built when the
// flow is, into a table parallel to flows[].

// Reads --domains and sizes the DNS packet for the longest name it can produce. Call after the
// configuration is parsed and before flows are generated.
void dns_init();

void dns_build_message(uint64_t flow_idx);
void dns_build_all_messages();

// Turns a packet from the DNS template into the response for flows[flow_idx].
void dns_modify_packet(byte_t *pkt, uint64_t flow_idx);

rte_be32_t dns_resolver_addr();
