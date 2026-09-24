#include "dns.h"

#include <rte_byteorder.h>
#include <rte_common.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_random.h>
#include <rte_udp.h>

#include <algorithm>
#include <cassert>
#include <cinttypes>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include "config.h"
#include "flows.h"
#include "log.h"

// A watched pattern, as its labels; "*" is a wildcard.
using pattern_t = std::vector<std::string>;

struct dns_message_t {
  uint16_t len;
  uint8_t bytes[DNS_MAX_MESSAGE_BYTES];
};

static std::vector<pattern_t> patterns;
static std::vector<dns_message_t> messages; // one per flow, indexed like flows[]

static const rte_be32_t resolver_addr = rte_cpu_to_be_32(RTE_IPV4(8, 8, 8, 8));

rte_be32_t dns_resolver_addr() { return resolver_addr; }

static std::vector<pattern_t> read_patterns(const std::string &fname) {
  std::ifstream in(fname);
  if (!in) {
    rte_exit(EXIT_FAILURE, "DNS mode: could not open the domains file %s\n", fname.c_str());
  }

  std::vector<pattern_t> out;
  std::string line;
  while (std::getline(in, line)) {
    const size_t first = line.find_first_not_of(" \t\r");
    if (first == std::string::npos || line[first] == '#') {
      continue;
    }
    line = line.substr(first, line.find_last_not_of(" \t\r") - first + 1);

    pattern_t pattern;
    size_t wildcards = 0;
    size_t start     = 0;
    while (start <= line.size()) {
      size_t dot = line.find('.', start);
      if (dot == std::string::npos) {
        dot = line.size();
      }
      const std::string label = line.substr(start, dot - start);
      if (label.empty() || label.size() > DNS_MAX_LABEL_LEN) {
        rte_exit(EXIT_FAILURE, "DNS mode: `%s` has a label that is empty or longer than %d bytes\n", line.c_str(), DNS_MAX_LABEL_LEN);
      }
      if (label == "*") {
        // The NF only takes wildcards that lead a pattern.
        if (pattern.size() != wildcards) {
          rte_exit(EXIT_FAILURE, "DNS mode: `%s` has a wildcard after a spelled-out label\n", line.c_str());
        }
        wildcards++;
      }
      pattern.push_back(label);
      start = dot + 1;
    }
    if (pattern.size() > DNS_MAX_LABELS) {
      rte_exit(EXIT_FAILURE, "DNS mode: `%s` has more than %d labels\n", line.c_str(), DNS_MAX_LABELS);
    }
    out.push_back(pattern);
  }

  if (out.empty()) {
    rte_exit(EXIT_FAILURE, "DNS mode: %s names no domain\n", fname.c_str());
  }

  return out;
}

static bytes_t name_wire_size(const pattern_t &pattern) {
  bytes_t size = 1; // the terminating zero label
  for (const std::string &label : pattern) {
    size += 1 + (label == "*" ? DNS_WILDCARD_LABEL_LEN : label.size());
  }
  return size;
}

void dns_init() {
  patterns = read_patterns(config.domains_fname);

  bytes_t longest_name_size = 0;
  for (const pattern_t &pattern : patterns) {
    longest_name_size = std::max(longest_name_size, name_wire_size(pattern));
  }

  // Every DNS packet is the same size, so that the transmit path never resizes an mbuf: the size
  // fits the longest name, and a shorter message leaves whatever the buffer held past its answer
  // (the template's fill, or a previous occupant's tail), which no parser reads past -- the walk
  // ends at the first A record.
  const bytes_t message_size =
      sizeof(struct dns_hdr_t) + longest_name_size + 2 * sizeof(uint16_t) + sizeof(struct dns_rr_hdr_t) + sizeof(uint32_t);
  const bytes_t wire_size =
      RTE_ETHER_CRC_LEN + sizeof(struct rte_ether_hdr) + sizeof(struct rte_ipv4_hdr) + sizeof(struct rte_udp_hdr) + message_size;

  config.dns_pkt_size = std::max(wire_size, MIN_PKT_SIZE);

  LOG("DNS mode: %zu watched domains, longest name %" PRIu64 " bytes, DNS packets %" PRIu64 " bytes", patterns.size(), longest_name_size,
      config.dns_pkt_size);
}

static void random_label(char *out) {
  static const char alphabet[] = "abcdefghijklmnopqrstuvwxyz0123456789";
  for (size_t i = 0; i < DNS_WILDCARD_LABEL_LEN; i++) {
    out[i] = alphabet[rte_rand() % (sizeof(alphabet) - 1)];
  }
}

void dns_build_message(uint64_t flow_idx) {
  assert(flow_idx < flows.size() && "Invalid flow index");
  assert(!patterns.empty() && "dns_init() was not called");

  if (messages.size() != flows.size()) {
    messages.resize(flows.size());
  }

  const rte_be32_t server  = flows[flow_idx].src_ip;
  const pattern_t &pattern = patterns[rte_rand() % patterns.size()];
  dns_message_t &msg       = messages[flow_idx];
  uint8_t *p               = msg.bytes;

  const struct dns_hdr_t hdr = {
      .id           = rte_cpu_to_be_16(0x1234),
      .flags        = rte_cpu_to_be_16(DNS_FLAGS_RESPONSE),
      .q_count      = rte_cpu_to_be_16(1),
      .answer_count = rte_cpu_to_be_16(1),
      .auth_rec     = 0,
      .addn_rec     = 0,
  };
  memcpy(p, &hdr, sizeof(hdr));
  p += sizeof(hdr);

  for (const std::string &label : pattern) {
    if (label == "*") {
      *p++ = DNS_WILDCARD_LABEL_LEN;
      random_label((char *)p);
      p += DNS_WILDCARD_LABEL_LEN;
    } else {
      *p++ = (uint8_t)label.size();
      memcpy(p, label.data(), label.size());
      p += label.size();
    }
  }
  *p++ = 0;

  const uint16_t qtype  = rte_cpu_to_be_16(DNS_TYPE_A);
  const uint16_t qclass = rte_cpu_to_be_16(DNS_CLASS_IN);
  memcpy(p, &qtype, sizeof(qtype));
  p += sizeof(qtype);
  memcpy(p, &qclass, sizeof(qclass));
  p += sizeof(qclass);

  const struct dns_rr_hdr_t answer = {
      .name      = rte_cpu_to_be_16(DNS_NAME_POINTER),
      .type      = rte_cpu_to_be_16(DNS_TYPE_A),
      .rr_class  = rte_cpu_to_be_16(DNS_CLASS_IN),
      .ttl       = rte_cpu_to_be_32(DNS_TTL),
      .rd_length = rte_cpu_to_be_16(sizeof(server)),
  };
  memcpy(p, &answer, sizeof(answer));
  p += sizeof(answer);
  memcpy(p, &server, sizeof(server));
  p += sizeof(server);

  msg.len = (uint16_t)(p - msg.bytes);
  assert(msg.len <= DNS_MAX_MESSAGE_BYTES);
}

void dns_build_all_messages() {
  LOG("DNS mode: building a DNS response for each of %zu flows...", flows.size());
  messages.resize(flows.size());
  for (uint64_t i = 0; i < flows.size(); i++) {
    dns_build_message(i);
  }
}

void dns_modify_packet(byte_t *pkt, uint64_t flow_idx) {
  struct rte_ether_hdr *ether_hdr = (struct rte_ether_hdr *)pkt;
  struct rte_ipv4_hdr *ip_hdr     = (struct rte_ipv4_hdr *)(ether_hdr + 1);
  struct rte_udp_hdr *udp_hdr     = (struct rte_udp_hdr *)(ip_hdr + 1);
  uint8_t *payload                = (uint8_t *)(udp_hdr + 1);

  const rte_be32_t client      = flows[flow_idx].dst_ip;
  const rte_be16_t client_port = flows[flow_idx].dst_port;
  const dns_message_t &msg     = messages[flow_idx];

  ip_hdr->src_addr  = resolver_addr;
  ip_hdr->dst_addr  = client;
  udp_hdr->src_port = rte_cpu_to_be_16(DNS_PORT);
  udp_hdr->dst_port = client_port;

  memcpy(payload, msg.bytes, msg.len);
}
