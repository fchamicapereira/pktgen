#include <algorithm>
#include <pcap.h>
#include <rte_cycles.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_ip.h>
#include <rte_lcore.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <rte_random.h>
#include <rte_tcp.h>
#include <rte_udp.h>
#include <signal.h>
#include <stdint.h>
#include <time.h>

#include <atomic>
#include <chrono>
#include <optional>
#include <iomanip>
#include <iostream>
#include <memory>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "types.h"
#include "clock.h"
#include "flows.h"
#include "log.h"
#include "random.h"
#include "stats.h"
#include "config.h"
#include "cmdline.h"
#include "dns.h"

// Source/destination MACs
const struct rte_ether_addr src_mac = {{0xb4, 0x96, 0x91, 0xa4, 0x02, 0xe9}};
const struct rte_ether_addr dst_mac = {{0xb4, 0x96, 0x91, 0xa4, 0x04, 0x21}};

volatile bool quit;
std::atomic<uint64_t> shared_flow_idx_counter{0};

static void signal_handler(int signum) {
  (void)signum;
  quit = true;
}

static const struct rte_eth_conf port_conf_default = {};

// Per worker configuration
struct worker_config_t {
  bool ready;

  struct rte_mempool *pool;
  const uint16_t queue_id;

  const bytes_t pkt_size;
  const std::optional<std::vector<uint64_t>> worker_flow_idx_seq;
  const std::optional<std::vector<uint64_t>> worker_warmup_flow_idx_seq;
  const runtime_config_t *runtime;

  worker_config_t(struct rte_mempool *_pool, uint16_t _queue_id, bytes_t _pkt_size,
                  std::optional<std::vector<uint64_t>> _worker_flow_idx_seq,
                  std::optional<std::vector<uint64_t>> _worker_warmup_flow_idx_seq, const runtime_config_t *_runtime)
      : ready(false), pool(_pool), queue_id(_queue_id), pkt_size(_pkt_size), worker_flow_idx_seq(std::move(_worker_flow_idx_seq)),
        worker_warmup_flow_idx_seq(std::move(_worker_warmup_flow_idx_seq)), runtime(_runtime) {}
};

// Initializes a given port using global settings.
static inline int port_init(uint16_t port, unsigned num_rx_queues, unsigned num_tx_queues, struct rte_mempool **mbuf_pools) {
  struct rte_eth_conf port_conf = port_conf_default;
  const uint16_t rx_rings = num_rx_queues, tx_rings = num_tx_queues;
  uint16_t nb_rxd = DESC_RING_SIZE;
  uint16_t nb_txd = DESC_RING_SIZE;
  int retval;
  uint16_t q;
  struct rte_eth_dev_info dev_info;
  struct rte_eth_txconf txconf;

  if (!rte_eth_dev_is_valid_port(port))
    return -1;

  retval = rte_eth_dev_info_get(port, &dev_info);
  if (retval != 0) {
    rte_exit(EXIT_FAILURE, "Error during getting device (port %u) info: %s\n", port, strerror(-retval));
  }

  if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE)
    port_conf.txmode.offloads |= RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE;

  if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_OUTER_IPV4_CKSUM)
    port_conf.txmode.offloads |= RTE_ETH_TX_OFFLOAD_OUTER_IPV4_CKSUM;

  if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM)
    port_conf.txmode.offloads |= RTE_ETH_TX_OFFLOAD_OUTER_UDP_CKSUM;

  // Enable RX in promiscuous mode, just in case
  rte_eth_promiscuous_enable(port);
  if (rte_eth_promiscuous_get(port) != 1) {
    return retval;
  }

  /* Configure the Ethernet device. */
  retval = rte_eth_dev_configure(port, rx_rings, tx_rings, &port_conf);
  if (retval != 0)
    return retval;

  retval = rte_eth_dev_adjust_nb_rx_tx_desc(port, &nb_rxd, &nb_txd);
  if (retval != 0)
    return retval;

  /* Allocate and set up 1 RX queue per RX worker port. */
  for (q = 0; q < rx_rings; q++) {
    retval = rte_eth_rx_queue_setup(port, q, nb_rxd, rte_eth_dev_socket_id(port), NULL, mbuf_pools[q]);
    if (retval < 0)
      return retval;
  }

  txconf          = dev_info.default_txconf;
  txconf.offloads = port_conf.txmode.offloads;
  /* Allocate and set up 1 TX queue per TX worker port. */
  for (q = 0; q < tx_rings; q++) {
    retval = rte_eth_tx_queue_setup(port, q, nb_txd, rte_eth_dev_socket_id(port), &txconf);
    if (retval < 0)
      return retval;
  }

  // Reset all stats.
  retval = rte_eth_stats_reset(port);
  if (retval != 0)
    return retval;

  retval = rte_eth_xstats_reset(port);
  if (retval != 0)
    return retval;

  /* Start the port. */
  retval = rte_eth_dev_start(port);
  if (retval < 0)
    return retval;

  return 0;
}

struct rte_mempool *create_mbuf_pool(unsigned lcore_id) {
  // Two sample sets per worker: data packets, and DNS responses in DNS mode.
  const unsigned mbuf_entries = RTE_MAX(MBUF_CACHE_SIZE + BURST_SIZE + 2 * NUM_SAMPLE_PACKETS, MIN_NUM_MBUFS);

  /* Creates a new mempool in memory to hold the mbufs. */
  char MBUF_POOL_NAME[20];
  sprintf(MBUF_POOL_NAME, "MBUF_POOL_%u", lcore_id);

  unsigned socket_id = rte_lcore_to_socket_id(lcore_id);

  struct rte_mempool *mbuf_pool =
      rte_pktmbuf_pool_create(MBUF_POOL_NAME, mbuf_entries, MBUF_CACHE_SIZE, 0, RTE_MBUF_DEFAULT_BUF_SIZE, socket_id);

  if (mbuf_pool == NULL) {
    rte_exit(EXIT_FAILURE, "Failed to create mbuf pool\n");
  }

  return mbuf_pool;
}

void wait_to_start() {
  uint64_t last_cnt = runtime_config.update_cnt;
  while (!quit) {
    if (runtime_config.running && (runtime_config.rate_per_core > 0)) {
      break;
    }
    while ((runtime_config.update_cnt == last_cnt) && !quit) {
      sleep_ms(100);
    }
    last_cnt = runtime_config.update_cnt;
  }
}

static void generate_template_packet(byte_t *pkt, uint16_t size) {
  bytes_t current_pkt_size = 0;
  byte_t *current_pkt_ptr  = pkt;

  struct rte_ether_hdr *ether_hdr = (struct rte_ether_hdr *)pkt;
  current_pkt_size += sizeof(rte_ether_hdr);
  current_pkt_ptr += sizeof(rte_ether_hdr);

  ether_hdr->src_addr   = src_mac;
  ether_hdr->dst_addr   = dst_mac;
  ether_hdr->ether_type = rte_cpu_to_be_16(RTE_ETHER_TYPE_IPV4);

  struct rte_ipv4_hdr *ip_hdr = (struct rte_ipv4_hdr *)(ether_hdr + 1);
  current_pkt_size += sizeof(rte_ipv4_hdr);
  current_pkt_ptr += sizeof(rte_ipv4_hdr);

  ip_hdr->version_ihl     = RTE_IPV4_VHL_DEF;
  ip_hdr->type_of_service = 0;
  ip_hdr->total_length    = rte_cpu_to_be_16(size - sizeof(rte_ether_hdr));
  ip_hdr->packet_id       = 0;
  ip_hdr->fragment_offset = 0;
  ip_hdr->time_to_live    = 64;
  ip_hdr->next_proto_id   = IPPROTO_UDP;
  ip_hdr->hdr_checksum    = 0; // Parameter
  ip_hdr->src_addr        = 0; // Parameter
  ip_hdr->dst_addr        = 0; // Parameter

  if (config.tcp_syn) {
    // SYN flood: every packet is a TCP SYN with a fixed sequence number. This is not TCP traffic
    // (no handshake, no state, no checksum). Flows are still identified by the 4-tuple, and the
    // ports sit at the same offsets as in the UDP header, so modify_packet() needs no changes.
    ip_hdr->next_proto_id = IPPROTO_TCP;

    struct rte_tcp_hdr *tcp_hdr = (struct rte_tcp_hdr *)(ip_hdr + 1);
    current_pkt_size += sizeof(rte_tcp_hdr);
    current_pkt_ptr += sizeof(rte_tcp_hdr);

    memset(tcp_hdr, 0, sizeof(rte_tcp_hdr));
    tcp_hdr->src_port  = 0; // Parameter
    tcp_hdr->dst_port  = 0; // Parameter
    tcp_hdr->sent_seq  = rte_cpu_to_be_32(1);
    tcp_hdr->data_off  = (sizeof(rte_tcp_hdr) / 4) << 4;
    tcp_hdr->tcp_flags = RTE_TCP_SYN_FLAG;
    tcp_hdr->rx_win    = rte_cpu_to_be_16(UINT16_MAX);
  } else {
    // Initialize the UDP header
    struct rte_udp_hdr *udp_hdr = (struct rte_udp_hdr *)(ip_hdr + 1);
    current_pkt_size += sizeof(rte_udp_hdr);
    current_pkt_ptr += sizeof(rte_udp_hdr);

    udp_hdr->src_port    = 0; // Parameter
    udp_hdr->dst_port    = 0; // Parameter
    udp_hdr->dgram_cksum = 0;
    udp_hdr->dgram_len   = rte_cpu_to_be_16(size - (sizeof(rte_ether_hdr) + sizeof(rte_ipv4_hdr)));
  }

  if (config.kvs_mode) {
    struct rte_udp_hdr *udp_hdr = (struct rte_udp_hdr *)(ip_hdr + 1);
    udp_hdr->dst_port           = rte_cpu_to_be_16(KVSTORE_PORT);

    struct kvs_hdr_t *kvs_hdr = (struct kvs_hdr_t *)(udp_hdr + 1);
    current_pkt_size += sizeof(kvs_hdr_t);
    current_pkt_ptr += sizeof(kvs_hdr_t);

    kvs_hdr->op = KVS_OP_PUT;
    memset(kvs_hdr->key, 0, KEY_SIZE_BYTES);
    memset(kvs_hdr->value, 0, MAX_VALUE_SIZE_BYTES);
    kvs_hdr->status      = KVS_STATUS_MISS;
    kvs_hdr->client_port = 0;
  }

  constexpr uint16_t max_pkt_size_no_crc = MAX_PKT_SIZE - RTE_ETHER_CRC_LEN;

  byte_t *payload      = current_pkt_ptr;
  bytes_t payload_size = max_pkt_size_no_crc - current_pkt_size;
  memset(payload, 0xff, payload_size);
}

static void modify_packet(byte_t *pkt, const flow_t &flow, enum kvs_op kvs_op) {
  struct rte_ether_hdr *ether_hdr = (struct rte_ether_hdr *)pkt;
  struct rte_ipv4_hdr *ip_hdr     = (struct rte_ipv4_hdr *)(ether_hdr + 1);
  // The ports are the first four bytes of both the UDP and the TCP header, so this view also
  // serves the --tcp-syn packets.
  struct rte_udp_hdr *udp_hdr = (struct rte_udp_hdr *)(ip_hdr + 1);

  ip_hdr->next_proto_id = config.tcp_syn ? IPPROTO_TCP : IPPROTO_UDP;

  if (config.kvs_mode) {
    ip_hdr->src_addr  = flow.src_ip;
    udp_hdr->src_port = flow.src_port;
    udp_hdr->dst_port = rte_cpu_to_be_16(KVSTORE_PORT);

    struct kvs_hdr_t *kvs_hdr = (struct kvs_hdr_t *)(udp_hdr + 1);
    kvs_hdr->op               = kvs_op;
    memcpy(kvs_hdr->key, flow.kvs_key, KEY_SIZE_BYTES);
    memcpy(kvs_hdr->value, flow.kvs_value, MAX_VALUE_SIZE_BYTES);
  } else {
    ip_hdr->src_addr  = flow.src_ip;
    udp_hdr->src_port = flow.src_port;
    ip_hdr->dst_addr  = flow.dst_ip;
    udp_hdr->dst_port = flow.dst_port;
  }
}

static void generate_dns_template_packet(byte_t *pkt) {
  generate_template_packet(pkt, config.dns_pkt_size - RTE_ETHER_CRC_LEN);

  struct rte_ether_hdr *ether_hdr = (struct rte_ether_hdr *)pkt;
  struct rte_ipv4_hdr *ip_hdr     = (struct rte_ipv4_hdr *)(ether_hdr + 1);
  struct rte_udp_hdr *udp_hdr     = (struct rte_udp_hdr *)(ip_hdr + 1);

  ip_hdr->src_addr  = dns_resolver_addr();
  udp_hdr->src_port = rte_cpu_to_be_16(DNS_PORT);
}

// A DNS-mode warmup sends nothing but DNS packets; otherwise one every few hundred packets does
// not move the average.
static inline bits_t paced_pkt_bits(const worker_config_t *worker_config) {
  const bytes_t size = (config.dns_mode && config.warmup_active) ? config.dns_pkt_size : worker_config->pkt_size;
  return size * 8;
}

static void dump_flows_to_file() {
  bytes_t pkt_size_without_crc = config.pkt_size - 4;

  byte_t template_packet[MAX_PKT_SIZE];
  generate_template_packet(template_packet, pkt_size_without_crc);

  struct pcap_pkthdr header = {
      .ts = {.tv_sec = 0, .tv_usec = 0}, .caplen = (bpf_u_int32)pkt_size_without_crc, .len = (bpf_u_int32)pkt_size_without_crc};

  byte_t dns_template_packet[MAX_PKT_SIZE];
  struct pcap_pkthdr dns_header = header;
  if (config.dns_mode) {
    generate_dns_template_packet(dns_template_packet);
    dns_header.caplen = dns_header.len = (bpf_u_int32)(config.dns_pkt_size - RTE_ETHER_CRC_LEN);
  }

  pcap_t *p         = NULL;
  pcap_dumper_t *pd = NULL;

  p = pcap_open_dead(DLT_EN10MB, 65535);
  assert(p);

  if ((pd = pcap_dump_open(p, DEFAULT_FLOWS_FILE)) == NULL) {
    fprintf(stderr, "Error opening savefile \"%s\" for writing: %s\n", DEFAULT_FLOWS_FILE, pcap_geterr(p));
    exit(7);
  }

  const std::vector<flow_t> &flows = get_generated_flows();
  for (uint64_t i = 0; i < flows.size(); i++) {
    // In DNS mode, each pair's announcement precedes its data, as it does on the wire.
    if (config.dns_mode) {
      dns_modify_packet(dns_template_packet, i);
      pcap_dump((u_char *)pd, &dns_header, dns_template_packet);
    }
    modify_packet(template_packet, flows[i], KVS_OP_GET);
    pcap_dump((u_char *)pd, &header, template_packet);
  }

  pcap_dump_close(pd);
  pcap_close(p);
}

// Given a desired throughput and (expected) packet size, computes the number of
// TSC ticks per packet burst.
static inline uint64_t compute_ticks_per_burst(rate_gbps_t rate, bits_t pkt_size) {
  // Traffic-gen is disabled
  if (rate == 0) {
    return 0;
  }

  pkt_size += 20 * 8; // Preamble and inter-frame gap: packet sizes already include the CRC.
  double packets_per_us = (rate * 1000 / pkt_size);
  uint64_t ticks_per_us = clock_scale();

  // (ticks/us * packets/burst) / (packets/us)
  return (ticks_per_us * BURST_SIZE) / packets_per_us;
}

static int tx_worker_main(void *arg) {
  worker_config_t *worker_config = (worker_config_t *)arg;

  const std::vector<flow_t> &flows                             = get_generated_flows();
  const bytes_t pkt_size_without_crc                           = worker_config->pkt_size - RTE_ETHER_CRC_LEN;
  const size_t num_total_flows                                 = flows.size();
  const std::vector<std::vector<enum kvs_op>> kvs_ops_per_flow = generate_kvs_ops_per_flow();
  const size_t total_kvs_ops_per_flow                          = kvs_ops_per_flow[0].size();
  const std::vector<uint64_t> &local_seq                       = config.sync_cores ? flow_idx_seq : *worker_config->worker_flow_idx_seq;
  const std::vector<uint64_t> &local_warmup_seq = config.sync_cores ? warmup_flow_idx_seq : *worker_config->worker_warmup_flow_idx_seq;

  struct rte_mbuf **mbufs = (struct rte_mbuf **)rte_malloc("mbufs", sizeof(rte_mbuf *) * NUM_SAMPLE_PACKETS, 0);
  if (mbufs == NULL) {
    rte_exit(EXIT_FAILURE, "Cannot allocate mbufs\n");
  }

  byte_t template_packet[MAX_PKT_SIZE];
  generate_template_packet(template_packet, pkt_size_without_crc);

  // Prefill buffers with template packet.
  for (uint32_t i = 0; i < NUM_SAMPLE_PACKETS; i++) {
    mbufs[i] = rte_pktmbuf_alloc(worker_config->pool);

    if (unlikely(mbufs[i] == nullptr)) {
      rte_exit(EXIT_FAILURE, "Failed to create mbuf\n");
    }

    rte_pktmbuf_append(mbufs[i], pkt_size_without_crc);
    rte_memcpy(rte_pktmbuf_mtod(mbufs[i], void *), template_packet, pkt_size_without_crc);
  }

  // A burst draws from either set, so no packet is ever resized on the transmit path.
  struct rte_mbuf **dns_mbufs = nullptr;
  if (config.dns_mode) {
    dns_mbufs = (struct rte_mbuf **)rte_malloc("dns mbufs", sizeof(rte_mbuf *) * NUM_SAMPLE_PACKETS, 0);
    if (dns_mbufs == NULL) {
      rte_exit(EXIT_FAILURE, "Cannot allocate DNS mbufs\n");
    }

    const bytes_t dns_pkt_size_without_crc = config.dns_pkt_size - RTE_ETHER_CRC_LEN;
    byte_t dns_template_packet[MAX_PKT_SIZE];
    generate_dns_template_packet(dns_template_packet);

    for (uint32_t i = 0; i < NUM_SAMPLE_PACKETS; i++) {
      dns_mbufs[i] = rte_pktmbuf_alloc(worker_config->pool);

      if (unlikely(dns_mbufs[i] == nullptr)) {
        rte_exit(EXIT_FAILURE, "Failed to create DNS mbuf\n");
      }

      rte_pktmbuf_append(dns_mbufs[i], dns_pkt_size_without_crc);
      rte_memcpy(rte_pktmbuf_mtod(dns_mbufs[i], void *), dns_template_packet, dns_pkt_size_without_crc);
    }
  }

  // Triger clock scale calculation beforehand, as it pauses the execution for 1 second.
  clock_scale();

  worker_config->ready = true;
  wait_to_start();

  uint64_t last_update_cnt = 0;

  // Rate-limiting
  ticks_t ticks_per_burst = compute_ticks_per_burst(worker_config->runtime->rate_per_core, paced_pkt_bits(worker_config));

  // Rate control
  ticks_t period_end_tick   = 0;
  ticks_t first_tick        = now();
  ticks_t period_start_tick = first_tick;

  ticks_t elapsed_ticks      = 0;
  uint32_t mbuf_burst_offset = 0;

  bytes_t total_pkt_size          = 0;
  uint64_t num_total_tx           = 0;
  uint64_t local_flow_idx_counter = 0;

  std::vector<size_t> chosen_kvs_op_idxs(num_total_flows, 0);

  uint16_t queue_id = worker_config->queue_id;

  // Churn: every flow is replaced once per flow_ttl, spread evenly in time. Each worker owns the
  // flow indexes congruent to its id modulo the worker count and replaces the next one of them
  // every churn_interval ticks, the workers staggered so that the fleet's replacements are evenly
  // spaced too. The cadence is by time alone: churn used to fire off per-flow timers checked on
  // the flow being sent, and every worker that sent a flow fired that flow's timer, so a random
  // sequence (every worker sends every flow) churned num_cores times the configured rate, with
  // every worker replacing the same index in lockstep, while the sequential uniform walk (each
  // worker sends its own share) churned the configured rate but only ever a share of the indexes.
  const uint16_t num_workers = config.tx.num_cores;
  ticks_t flow_ticks         = worker_config->runtime->flow_ttl * clock_scale() / 1000;
  ticks_t churn_interval     = std::max<ticks_t>(1, flow_ticks / num_total_flows * num_workers);
  ticks_t next_churn_tick    = first_tick + queue_id * (flow_ticks / num_total_flows);
  uint64_t churn_flow_idx    = queue_id;

  // Counted down rather than computed: no division and no random number per packet.
  const bool dns_mode                   = config.dns_mode;
  const uint64_t pkts_per_dns_response  = config.pkts_per_dns_response;
  uint64_t pkts_until_next_dns_response = pkts_per_dns_response;
  uint32_t dns_mbuf_offset              = 0;
  rte_mbuf *burst[BURST_SIZE];

  // Run until the application is killed
  while (likely(!quit)) {
    // Check if the configuration was updated. We probably need to recompute some stuff before running again.
    if (unlikely(worker_config->runtime->update_cnt > last_update_cnt)) {
      elapsed_ticks += now() - first_tick;
      wait_to_start();

      last_update_cnt = worker_config->runtime->update_cnt;
      ticks_per_burst = compute_ticks_per_burst(worker_config->runtime->rate_per_core, paced_pkt_bits(worker_config));
      flow_ticks      = worker_config->runtime->flow_ttl * clock_scale() / 1000;
      churn_interval  = std::max<ticks_t>(1, flow_ticks / num_total_flows * num_workers);
      first_tick      = now();
      next_churn_tick = first_tick + queue_id * (flow_ticks / num_total_flows);
    }

    period_end_tick = (period_start_tick + ticks_per_burst);

    // Inducing churn by randomizing flows during run.
    while (flow_ticks > 0 && period_start_tick >= next_churn_tick) {
      randomize_flow(churn_flow_idx);
      churn_flow_idx = (churn_flow_idx + num_workers) % num_total_flows;
      next_churn_tick += churn_interval;
    }

    rte_mbuf **data_burst = mbufs + mbuf_burst_offset;
    mbuf_burst_offset     = (mbuf_burst_offset + BURST_SIZE) % NUM_SAMPLE_PACKETS;

    const uint64_t burst_base =
        config.sync_cores ? shared_flow_idx_counter.fetch_add(BURST_SIZE, std::memory_order_relaxed) : local_flow_idx_counter;

    // In warmup mode, walk the warmup sequence (every flow once) instead of the distribution.
    const bool warmup                = config.warmup_active;
    const std::vector<uint64_t> &seq = warmup ? local_warmup_seq : local_seq;
    const size_t seq_size            = seq.size();

    // Generate a burst of packets
    for (int i = 0; i < BURST_SIZE; i++) {
      const uint64_t flow_idx   = seq[(burst_base + i) % seq_size];
      size_t &chosen_kvs_op_idx = chosen_kvs_op_idxs[flow_idx];
      enum kvs_op chosen_kvs_op = kvs_ops_per_flow[flow_idx][chosen_kvs_op_idx];
      chosen_kvs_op_idx         = (chosen_kvs_op_idx + 1) % total_kvs_ops_per_flow;

      flow_t &flow = ::flows[flow_idx];

      bool send_dns_response = false;
      if (dns_mode) {
        if (warmup || !flow.dns_announced) {
          send_dns_response = true;
        } else if (pkts_per_dns_response != 0 && --pkts_until_next_dns_response == 0) {
          pkts_until_next_dns_response = pkts_per_dns_response;
          send_dns_response            = true;
        }
      }

      rte_mbuf *mbuf;
      if (send_dns_response) {
        mbuf            = dns_mbufs[dns_mbuf_offset];
        dns_mbuf_offset = (dns_mbuf_offset + 1) % NUM_SAMPLE_PACKETS;
        dns_modify_packet(rte_pktmbuf_mtod(mbuf, byte_t *), flow_idx);
        flow.dns_announced = 1;
      } else {
        mbuf = data_burst[i];
        modify_packet(rte_pktmbuf_mtod(mbuf, byte_t *), flow, chosen_kvs_op);
      }

      total_pkt_size += mbuf->pkt_len;

      // HACK(sadok): Increase refcnt to avoid freeing.
      mbuf->refcnt = MIN_NUM_MBUFS;
      burst[i]     = mbuf;
    }

    num_total_tx += rte_eth_tx_burst(config.tx.port, queue_id, burst, BURST_SIZE);

    if (!config.sync_cores) {
      local_flow_idx_counter = (local_flow_idx_counter + BURST_SIZE) % seq_size;
    }

    while ((period_start_tick = now()) < period_end_tick) {
      // prevent the compiler from removing this loop
      __asm__ __volatile__("");
    }
  }

  rte_free(mbufs);

  return 0;
}

static void wait_port_up(uint16_t port_id) {
  struct rte_eth_link link;
  link.link_status = RTE_ETH_LINK_DOWN;

  LOG("Waiting for port %u...", port_id);

  while (link.link_status == RTE_ETH_LINK_DOWN) {
    int retval = rte_eth_link_get(port_id, &link);
    if (retval != 0) {
      rte_exit(EXIT_FAILURE, "Error getting port status (port %u) info: %s\n", port_id, strerror(-retval));
    }
    sleep_ms(100);
  }
}

static void test() {
  time_s_t duration = 5;
  rate_mbps_t rate  = 100 * 1000;
  churn_fpm_t churn = 0;

  LOG("Sending at %.2lf Mbps with churn %lu fpm...", rate, churn);
  cmd_rate(rate / 1e3);
  cmd_churn(churn);

  cmd_stats_reset();

  cmd_start();
  sleep_s(duration);
  cmd_stop();

  stats_t stats = get_stats();

  float loss = (float)(stats.tx_pkts - stats.rx_pkts) / stats.tx_pkts;

  bits_t tx_bits = (config.pkt_size + 20) * 8 * stats.tx_pkts;

  rate_mpps_t mpps = stats.tx_pkts / (duration * 1e6);
  rate_gbps_t gbps = tx_bits / (duration * 1e9);

  LOG("");
  LOG("~~~~~~ Pktgen ~~~~~~");
  LOG("  TX:   %" PRIu64 "", stats.tx_pkts);
  LOG("  RX:   %" PRIu64 "", stats.rx_pkts);
  LOG("  Loss: %.2lf", 100 * loss);
  LOG("  Mpps: %.2lf", mpps);
  LOG("  Gbps: %.2lf", gbps);
}

int main(int argc, char *argv[]) {
  quit = false;

  signal(SIGINT, signal_handler);
  signal(SIGQUIT, signal_handler);
  signal(SIGTERM, signal_handler);

  /* Initialize the Environment Abstraction Layer (EAL). */
  int ret = rte_eal_init(argc, argv);
  if (ret < 0) {
    rte_exit(EXIT_FAILURE, "Error with EAL initialization\n");
  }
  argc -= ret;
  argv += ret;

  // Parse command-line arguments
  config_init(argc, argv);
  config_print();

  struct rte_mempool **mbufs_pools = (struct rte_mempool **)rte_malloc("mbufs pools", sizeof(rte_mempool *) * config.tx.num_cores, 0);

  for (unsigned i = 0; i < config.tx.num_cores; i++) {
    unsigned lcore_id = config.tx.cores[i];
    mbufs_pools[i]    = create_mbuf_pool(lcore_id);
  }

  if (port_init(config.tx.port, config.tx.num_cores, config.tx.num_cores, mbufs_pools)) {
    rte_exit(EXIT_FAILURE, "Cannot init tx port %" PRIu16 "\n", 0);
  }

  if (config.rx.port != config.tx.port) {
    if (port_init(config.rx.port, 1, 1, mbufs_pools)) {
      rte_exit(EXIT_FAILURE, "Cannot init rx port %" PRIu16 "\n", 0);
    }
  }

  generate_flows();

  if (config.dump_flows_to_file) {
    dump_flows_to_file();
  }

  generate_flow_idx_sequence();
  generate_warmup_flow_idx_sequence();

  const std::vector<std::vector<uint64_t>> flow_idx_seq_per_worker =
      config.sync_cores ? std::vector<std::vector<uint64_t>>{} : generate_flow_idx_sequence_per_worker();
  const std::vector<std::vector<uint64_t>> warmup_flow_idx_seq_per_worker =
      config.sync_cores ? std::vector<std::vector<uint64_t>>{} : generate_warmup_flow_idx_sequence_per_worker();

  std::vector<std::unique_ptr<worker_config_t>> workers_configs(config.tx.num_cores);

  for (uint16_t i = 0; i < config.tx.num_cores; i++) {
    const uint16_t lcore_id = config.tx.cores[i];
    const uint16_t queue_id = i;

    std::optional<std::vector<uint64_t>> worker_seq = config.sync_cores ? std::nullopt : std::optional{flow_idx_seq_per_worker[i]};
    std::optional<std::vector<uint64_t>> worker_warmup_seq =
        config.sync_cores ? std::nullopt : std::optional{warmup_flow_idx_seq_per_worker[i]};

    workers_configs[i] = std::make_unique<worker_config_t>(mbufs_pools[i], queue_id, config.pkt_size, std::move(worker_seq),
                                                           std::move(worker_warmup_seq), &runtime_config);
    rte_eal_remote_launch(tx_worker_main, static_cast<void *>(workers_configs[i].get()), lcore_id);
  }

  // We no longer need the arrays. This doesn't free the mbufs themselves though, we still need them.
  rte_free(mbufs_pools);

  LOG("Waiting for workers...");

  for (std::unique_ptr<worker_config_t> &worker_config : workers_configs) {
    while (!worker_config->ready) {
      sleep_ms(100);
    }
  }

  wait_port_up(config.rx.port);
  wait_port_up(config.tx.port);

  if (config.test_and_exit) {
    test();
  } else {
    cmdline_start();
  }

  quit = true;
  LOG("Waiting for workers to finish...");

  // Wait for all processes to complete
  rte_eal_mp_wait_lcore();

  rte_eal_cleanup();

  return 0;
}