#pragma once

#include "types.h"

#include <optional>
#include <string>
#include <rte_lcore.h>
#include <pcap.h>

struct config_t {
  bool test_and_exit;
  bool dump_flows_to_file;

  uint64_t seed;
  uint32_t num_flows;
  enum traffic_dist_t dist;
  double zipf_param;
  bool force_unique_flows;
  bytes_t pkt_size;
  std::string pcap_fname;
  std::optional<uint32_t> logical_batch_size;

  bool sync_cores;
  bool kvs_mode;
  double kvs_get_ratio;
  bool tcp_syn;

  // DNS mode (--dns-mode), see dns.h.
  bool dns_mode;
  std::string domains_fname;
  double dns_ratio;
  uint64_t pkts_per_dns_response; // 0: only the announcements
  bytes_t dns_pkt_size;           // with CRC, like pkt_size; set by dns_init()

  // Warmup mode (console `warmup <state>`): workers cycle through the warmup flow index
  // sequence (every flow once) instead of the configured distribution.
  bool warmup_active;

  rate_gbps_t rate;

  struct {
    uint16_t port;
    uint16_t num_cores;
    uint16_t cores[RTE_MAX_LCORE];
  } tx;

  struct {
    uint16_t port;
  } rx;
};

extern struct config_t config;

void config_init(int argc, char **argv);
void config_print();
void config_print_usage(char **argv);
