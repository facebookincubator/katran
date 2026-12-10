/*
 * Copyright 2004-present Facebook. All Rights Reserved.
 * This is main balancer's application code
 */

#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#include "katran/lib/linux_includes/bpf.h"
#include "katran/lib/linux_includes/bpf_helpers.h"
#include "katran/lib/linux_includes/jhash.h"

#include "katran/lib/bpf/balancer_consts.h"
#include "katran/lib/bpf/balancer_helpers.h"
#include "katran/lib/bpf/balancer_lookups.h"
#include "katran/lib/bpf/balancer_maps.h"
#include "katran/lib/bpf/balancer_structs.h"
#include "katran/lib/bpf/handle_icmp.h"
#ifdef GUE_PTB_RELAY
#include "katran/lib/bpf/handle_gue_ptb.h"
#endif
#include "katran/lib/bpf/pckt_encap.h"
#include "katran/lib/bpf/pckt_parsing.h"

__attribute__((__always_inline__)) static inline __u32 get_packet_hash(
    struct packet_description* pckt,
    bool hash_16bytes) {
  if (hash_16bytes) {
    return jhash_2words(
        jhash(pckt->flow.srcv6, 16, INIT_JHASH_SEED_V6),
        pckt->flow.ports,
        INIT_JHASH_SEED);
  } else {
    return jhash_2words(pckt->flow.src, pckt->flow.ports, INIT_JHASH_SEED);
  }
}

__attribute__((__always_inline__)) static inline bool is_under_flood(
    __u64* cur_time) {
  __u32 conn_rate_key = MAX_VIPS + NEW_CONN_RATE_CNTR;
  struct lb_stats* conn_rate_stats =
      bpf_map_lookup_elem(&stats, &conn_rate_key);
  if (!conn_rate_stats) {
    return true;
  }
  *cur_time = bpf_ktime_get_ns();
  // we are going to check that new connections rate is less than predefined
  // value; conn_rate_stats.v1 contains number of new connections for the last
  // second, v2 - when last time quanta started.
  if ((*cur_time - conn_rate_stats->v2) > ONE_SEC) {
    // new time quanta; reseting counters
    conn_rate_stats->v1 = 1;
    conn_rate_stats->v2 = *cur_time;
  } else {
    conn_rate_stats->v1 += 1;
    if (conn_rate_stats->v1 > MAX_CONN_RATE) {
      // we are exceding max connections rate. bypasing lru update and
      // source routing lookup
      return true;
    }
  }
  return false;
}

__attribute__((__always_inline__)) static inline void
increment_ch_drop_no_real() {
  __u32 ch_drop_stats_key = MAX_VIPS + CH_DROP_STATS;
  struct lb_stats* ch_drop_stats =
      bpf_map_lookup_elem(&stats, &ch_drop_stats_key);
  if (!ch_drop_stats) {
    return;
  }
  ch_drop_stats->v1 += 1;
}

__attribute__((__always_inline__)) static inline void
increment_ch_drop_real_0() {
  __u32 ch_drop_stats_key = MAX_VIPS + CH_DROP_STATS;
  struct lb_stats* ch_drop_stats =
      bpf_map_lookup_elem(&stats, &ch_drop_stats_key);
  if (!ch_drop_stats) {
    return;
  }
  ch_drop_stats->v2 += 1;
}

__attribute__((__always_inline__)) static inline bool get_packet_dst(
    struct real_definition** real,
    struct packet_description* pckt,
    struct vip_meta* vip_info,
    bool is_ipv6,
    void* lru_map) {
  // to update lru w/ new connection
  struct real_pos_lru new_dst_lru = {};
  bool under_flood = false;
  bool src_found = false;
  __u32* real_pos;
  __u64 cur_time = 0;
  __u32 hash;
  __u32 key;

  under_flood = is_under_flood(&cur_time);

#ifdef LPM_SRC_LOOKUP
  if ((vip_info->flags & F_SRC_ROUTING) && !under_flood) {
    __u32* lpm_val;
    if (is_ipv6) {
      struct v6_lpm_key lpm_key_v6 = {};
      lpm_key_v6.prefixlen = 128;
      memcpy(lpm_key_v6.addr, pckt->flow.srcv6, 16);
      lpm_val = bpf_map_lookup_elem(&lpm_src_v6, &lpm_key_v6);
    } else {
      struct v4_lpm_key lpm_key_v4 = {};
      lpm_key_v4.addr = pckt->flow.src;
      lpm_key_v4.prefixlen = 32;
      lpm_val = bpf_map_lookup_elem(&lpm_src_v4, &lpm_key_v4);
    }
    if (lpm_val) {
      src_found = true;
      key = *lpm_val;
    }
    __u32 stats_key = MAX_VIPS + LPM_SRC_CNTRS;
    struct lb_stats* data_stats = bpf_map_lookup_elem(&stats, &stats_key);
    if (data_stats) {
      if (src_found) {
        data_stats->v2 += 1;
      } else {
        data_stats->v1 += 1;
      }
    }
  }
#endif
  if (!src_found) {
    bool hash_16bytes = is_ipv6;

    if (vip_info->flags & F_HASH_DPORT_ONLY) {
      // service which only use dst port for hash calculation
      // e.g. if packets has same dst port -> they will go to the same real.
      // usually VoIP related services.
      pckt->flow.port16[0] = pckt->flow.port16[1];
      memset(pckt->flow.srcv6, 0, 16);
    }
    hash = get_packet_hash(pckt, hash_16bytes) % RING_SIZE;
    key = RING_SIZE * (vip_info->vip_num) + hash;

    real_pos = bpf_map_lookup_elem(&ch_rings, &key);
    if (!real_pos) {
      return false;
    }
    key = *real_pos;
    if (key == 0) {
      // Real ids start from 1, so we don't map the id 0 to any real. This
      // is likely to happen if the ch ring for a vip is uninitialized.
      increment_ch_drop_real_0();
      return false;
    }
  }
  pckt->real_index = key;
  *real = bpf_map_lookup_elem(&reals, &key);
  if (!(*real)) {
    // The id we retrieved from the hash ring is out of bounds in the reals
    // array.
    increment_ch_drop_no_real();
    return false;
  }
  if (lru_map && !(vip_info->flags & F_LRU_BYPASS) && !under_flood &&
      !(pckt->flags & F_RST_SET)) {
    if (pckt->flow.proto == IPPROTO_UDP) {
      new_dst_lru.atime = cur_time;
    }
    new_dst_lru.pos = key;
    bpf_map_update_elem(lru_map, &pckt->flow, &new_dst_lru, BPF_ANY);
  }
  return true;
}

__attribute__((__always_inline__)) static inline void connection_table_lookup(
    struct real_definition** real,
    struct packet_description* pckt,
    void* lru_map,
    bool isGlobalLru) {
  struct real_pos_lru* dst_lru;
  __u64 cur_time;
  __u32 key;
  dst_lru = bpf_map_lookup_elem(lru_map, &pckt->flow);
  if (!dst_lru) {
    return;
  }
  if (!isGlobalLru && pckt->flow.proto == IPPROTO_UDP) {
    cur_time = bpf_ktime_get_ns();
    if (cur_time - dst_lru->atime > LRU_UDP_TIMEOUT) {
      return;
    }
    dst_lru->atime = cur_time;
  }
  key = dst_lru->pos;
  pckt->real_index = key;
  *real = bpf_map_lookup_elem(&reals, &key);
  return;
}

#ifdef INLINE_DECAP_GENERIC
__attribute__((__always_inline__)) static inline int check_decap_dst(
    struct packet_description* pckt,
    bool is_ipv6,
    bool* pass,
    __u32* out_decap_flags) {
  struct address dst_addr = {};
  struct lb_stats* data_stats;

  // Check if cross pop packet with shiv decap vip set
  if (is_ipv6) {
    memcpy(dst_addr.addrv6, pckt->flow.dstv6, 16);
  } else {
    dst_addr.addr = pckt->flow.dst;
  }
  __u32* decap_dst_flags = bpf_map_lookup_elem(&decap_dst, &dst_addr);

  if (decap_dst_flags) {
    *pass = false;
    *out_decap_flags = *decap_dst_flags;
    __u32 stats_key = MAX_VIPS + REMOTE_ENCAP_CNTRS;
    data_stats = bpf_map_lookup_elem(&stats, &stats_key);
    if (!data_stats) {
      return XDP_DROP;
    }
    data_stats->v1 += 1;
    return FURTHER_PROCESSING;
  }

#ifdef DECAP_STRICT_DESTINATION
  struct real_definition* host_primary_addrs;
  __u32 addr_index;

  if (is_ipv6) {
    addr_index = V6_SRC_INDEX;
    host_primary_addrs = bpf_map_lookup_elem(&pckt_srcs, &addr_index);
    if (host_primary_addrs) {
      // a workaround for eBPF's `__builtin_memcmp` bug
      if (host_primary_addrs->dstv6[0] != pckt->flow.dstv6[0] ||
          host_primary_addrs->dstv6[1] != pckt->flow.dstv6[1] ||
          host_primary_addrs->dstv6[2] != pckt->flow.dstv6[2] ||
          host_primary_addrs->dstv6[3] != pckt->flow.dstv6[3]) {
        // Since the outer packet destination does not match host IPv6,
        // do not decapsulate. It would allow to deliver the packet
        // to the correct network namespace.
        return XDP_PASS;
      }
    }
  } else {
    addr_index = V4_SRC_INDEX;
    host_primary_addrs = bpf_map_lookup_elem(&pckt_srcs, &addr_index);
    if (host_primary_addrs) {
      if (host_primary_addrs->dst != pckt->flow.dst) {
        // Since the outer packet destination does not match host IPv4,
        // do not decapsulate. It would allow to deliver the packet
        // to the correct network namespace.
        return XDP_PASS;
      }
    }
  }
#endif // DECAP_STRICT_DESTINATION

  return FURTHER_PROCESSING;
}

#endif // of INLINE_DECAP_GENERIC

#ifdef GLOBAL_LRU_LOOKUP

__attribute__((__always_inline__)) static inline int perform_global_lru_lookup(
    struct real_definition** dst,
    struct packet_description* pckt,
    __u32 cpu_num,
    struct vip_meta* vip_info,
    bool is_ipv6) {
  // lookup in the global cache
  void* g_lru_map = bpf_map_lookup_elem(&global_lru_maps, &cpu_num);
  __u32 global_lru_stats_key = MAX_VIPS + GLOBAL_LRU_CNTR;

  struct lb_stats* global_lru_stats =
      bpf_map_lookup_elem(&stats, &global_lru_stats_key);
  if (!global_lru_stats) {
    return XDP_DROP;
  }

  if (!g_lru_map) {
    // We were not able to retrieve the global lru for this cpu.
    // This counter should never be anything except 0 in prod.
    // We are going to use it for monitoring.
    global_lru_stats->v1 += 1; // global lru map doesn't exist for this cpu
    g_lru_map = &fallback_glru;
  }

  connection_table_lookup(dst, pckt, g_lru_map, /*isGlobalLru=*/true);
  if (*dst) {
    global_lru_stats->v2 += 1; // we routed a flow using global lru
  }

  return FURTHER_PROCESSING;
}

#endif // GLOBAL_LRU_LOOKUP

#ifdef INLINE_DECAP_IPIP
__attribute__((__always_inline__)) static inline int process_encaped_ipip_pckt(
    void** data,
    void** data_end,
    struct xdp_md* xdp,
    bool* is_ipv6,
    __u8* protocol,
    bool pass) {
  int action;
  if (*protocol == IPPROTO_IPIP) {
    if (*is_ipv6) {
      int offset = sizeof(struct ipv6hdr) + sizeof(struct ethhdr);
      if ((*data + offset) > *data_end) {
        return XDP_DROP;
      }
      action = decrement_ttl(*data, *data_end, offset, false);
      if (!decap_v6(xdp, data, data_end, true)) {
        return XDP_DROP;
      }
      *is_ipv6 = false;
    } else {
      int offset = sizeof(struct iphdr) + sizeof(struct ethhdr);
      if ((*data + offset) > *data_end) {
        return XDP_DROP;
      }
      action = decrement_ttl(*data, *data_end, offset, false);
      if (!decap_v4(xdp, data, data_end)) {
        return XDP_DROP;
      }
    }
  } else if (*protocol == IPPROTO_IPV6) {
    int offset = sizeof(struct ipv6hdr) + sizeof(struct ethhdr);
    if ((*data + offset) > *data_end) {
      return XDP_DROP;
    }
    action = decrement_ttl(*data, *data_end, offset, true);
    if (!decap_v6(xdp, data, data_end, false)) {
      return XDP_DROP;
    }
  }

  __u32 stats_key = MAX_VIPS + DECAP_CNTR;
  struct lb_stats* data_stats = bpf_map_lookup_elem(&stats, &stats_key);
  if (!data_stats) {
    return XDP_DROP;
  }
  if (is_ipv6) {
    data_stats->v2 += 1;
  } else {
    data_stats->v1 += 1;
  }
  if (action >= 0) {
    return action;
  }
  if (pass) {
    // pass packet to kernel after decapsulation
    return XDP_PASS;
  } else {
    // Increment XPop decap success counters based on inner packet type
    bool inner_ipv6 = (*protocol == IPPROTO_IPV6);
    __u32 xpop_stats_key = MAX_VIPS + XPOP_DECAP_SUCCESSFUL;
    struct lb_stats* xpop_stats_data =
        bpf_map_lookup_elem(&stats, &xpop_stats_key);
    if (xpop_stats_data) {
      if (inner_ipv6) {
        xpop_stats_data->v2 += 1; // IPv6 inner packets
      } else {
        xpop_stats_data->v1 += 1; // IPv4 inner packets
      }
    }
  }
  return recirculate(xdp);
}
#endif // of INLINE_DECAP_IPIP

#ifdef INLINE_DECAP_GUE
__attribute__((__always_inline__)) static inline void
incr_decap_vip_stats(void* data, __u64 nh_off, void* data_end, bool is_ipv6) {
  struct packet_description inner_pckt = {};
  struct vip_definition vip = {};
  struct vip_meta* vip_info;
  __u8 inner_protocol;
  __u16 inner_pkt_bytes;
  __u64 th_off = 0;
  if (parse_l3_headers(
          &inner_pckt,
          &inner_protocol,
          nh_off,
          &th_off,
          &inner_pkt_bytes,
          data,
          data_end,
          is_ipv6) >= 0) {
    return;
  }
  if (handle_if_icmp(data, data_end, th_off, &inner_pckt, inner_protocol) >=
      0) {
    return;
  }
  if (is_ipv6) {
    memcpy(vip.vipv6, inner_pckt.flow.dstv6, 16);
  } else {
    vip.vip = inner_pckt.flow.dst;
  }
  vip.proto = inner_pckt.flow.proto;

  // Get dst port from inner packet
  if (inner_protocol == IPPROTO_TCP) {
    if (!parse_tcp(data, data_end, is_ipv6, &inner_pckt)) {
      return;
    }
  }
  if (inner_protocol == IPPROTO_UDP) {
    if (!parse_udp(data, data_end, is_ipv6, &inner_pckt)) {
      return;
    }
  }
  vip.port = inner_pckt.flow.port16[1];
  // for inline_decap, use vip_info map to get vip_num for stats
  vip_info = bpf_map_lookup_elem(&vip_map, &vip);
  if (vip_info) {
    __u32 vip_num = vip_info->vip_num;
    // increment stats for vip_num
    struct lb_stats* decap_stats =
        bpf_map_lookup_elem(&decap_vip_stats, &vip_num);
    if (decap_stats) {
      decap_stats->v1 += 1;
    }
  }
}

__attribute__((__always_inline__)) static inline int process_encaped_gue_pckt(
    void** data,
    void** data_end,
    struct xdp_md* xdp,
    __u64 off,
    bool is_ipv6,
    bool pass,
    __u32 decap_flags) {
  int offset = 0;
  int action;
  bool inner_ipv6 = false;
  if (is_ipv6) {
    __u8 v6 = 0;
    offset =
        sizeof(struct ipv6hdr) + sizeof(struct ethhdr) + sizeof(struct udphdr);
    // 1 byte for gue v1 marker to figure out what is internal protocol
    if ((*data + offset + 1) > *data_end) {
      return XDP_DROP;
    }
    v6 = ((__u8*)(*data))[offset];
    v6 &= GUEV1_IPV6MASK;
    inner_ipv6 = v6 ? true : false;
    if (v6) {
      // inner packet is ipv6 as well
      action = decrement_ttl(*data, *data_end, offset, true);
      if (!gue_decap_v6(xdp, data, data_end, false)) {
        return XDP_DROP;
      }
    } else {
      // inner packet is ipv4
      action = decrement_ttl(*data, *data_end, offset, false);
      if (!gue_decap_v6(xdp, data, data_end, true)) {
        return XDP_DROP;
      }
    }
  } else {
    offset =
        sizeof(struct iphdr) + sizeof(struct ethhdr) + sizeof(struct udphdr);
    if ((*data + offset) > *data_end) {
      return XDP_DROP;
    }

    action = decrement_ttl(*data, *data_end, offset, false);
    if (!gue_decap_v4(xdp, data, data_end)) {
      return XDP_DROP;
    }
  }

  __u32 stats_key = MAX_VIPS + DECAP_CNTR;
  struct lb_stats* data_stats = bpf_map_lookup_elem(&stats, &stats_key);
  if (!data_stats) {
    return XDP_DROP;
  }
  if (is_ipv6) {
    data_stats->v2 += 1;
  } else {
    data_stats->v1 += 1;
  }

  if (action >= 0) {
    return action;
  }
  if (!pass && (decap_flags & DECAP_EGRESS)) {
    // Egress decap: decap complete, XDP_TX the inner packet directly.
    // The inner packet is a DSR response (src=VIP, dst=client) that needs
    // to be sent out the NIC toward the router for forwarding to the client.
    void* eth_data = (void*)(long)xdp->data;
    void* eth_data_end = (void*)(long)xdp->data_end;
    struct ethhdr* eth = eth_data;
    if ((void*)(eth + 1) > eth_data_end) {
      return XDP_DROP;
    }
    // Swap MAC addresses: incoming packet has router MAC as src,
    // our NIC MAC as dst. Swap so packet goes back to the router.
    __u8 tmp_mac[ETH_ALEN];
    __builtin_memcpy(tmp_mac, eth->h_dest, ETH_ALEN);
    __builtin_memcpy(eth->h_dest, eth->h_source, ETH_ALEN);
    __builtin_memcpy(eth->h_source, tmp_mac, ETH_ALEN);

    __u32 egress_stats_key = MAX_VIPS + EGRESS_DECAP_CNTR;
    struct lb_stats* egress_stats =
        bpf_map_lookup_elem(&stats, &egress_stats_key);
    if (egress_stats) {
      if (inner_ipv6) {
        egress_stats->v2 += 1;
      } else {
        egress_stats->v1 += 1;
      }
    }
    return XDP_TX;
  }
  if (pass) {
    // pass packet to kernel after decapsulation
    // increment stats after decapsulation
    incr_decap_vip_stats(*data, off, *data_end, inner_ipv6);
    return XDP_PASS;
  } else {
    // Increment XPop decap success counters based on inner packet type
    __u32 xpop_stats_key = MAX_VIPS + XPOP_DECAP_SUCCESSFUL;
    struct lb_stats* xpop_stats_data =
        bpf_map_lookup_elem(&stats, &xpop_stats_key);
    if (xpop_stats_data) {
      if (inner_ipv6) {
        xpop_stats_data->v2 += 1; // IPv6 inner packets
      } else {
        xpop_stats_data->v1 += 1; // IPv4 inner packets
      }
    }
  }
  return recirculate(xdp);
}
#endif // of INLINE_DECAP_GUE

#ifdef UDP_STABLE_ROUTING
__attribute__((__always_inline__)) static inline bool
process_udp_stable_routing(
    void* data,
    void* data_end,
    struct real_definition** dst,
    struct packet_description* pckt,
    bool is_ipv6) {
  __u32 stable_rt_stats_key = 0;
  struct lb_stable_rt_packets_stats* stable_rt_packets_stats =
      bpf_map_lookup_elem(&stable_rt_stats, &stable_rt_stats_key);
  if (!stable_rt_packets_stats) {
    return XDP_DROP;
  }
  struct udp_stable_rt_result usr =
      parse_udp_stable_rt_hdr(data, data_end, is_ipv6, pckt);
  if (usr.server_id > 0) {
    // server_id is expected to always be positive
    __u32 key = usr.server_id;
    __u32* real_pos = bpf_map_lookup_elem(&server_id_map, &key);
    if (real_pos) {
      // get a real position for the server id
      key = *real_pos;
      if (key != 0) {
        pckt->real_index = key;
        *dst = bpf_map_lookup_elem(&reals, &key);
        if (!*dst) {
          // fail to find a real server with the real pos, drop the packet
          stable_rt_packets_stats->cid_unknown_real_dropped += 1;
          return XDP_DROP;
        }
        // increment cid routed stats
        stable_rt_packets_stats->cid_routed += 1;
      }
    } else {
      // increment invalid server id stats
      stable_rt_packets_stats->cid_invalid_server_id += 1;
      stable_rt_packets_stats->ch_routed += 1;
    }
  } else {
    // cannot get a server id , fallback to lru or ch
    if (!usr.is_stable_rt_pkt) {
      // invalid packet type
      stable_rt_packets_stats->invalid_packet_type += 1;
    }
    stable_rt_packets_stats->ch_routed += 1;
  }
}
#endif // of UDP_STABLE_ROUTING

__attribute__((__always_inline__)) static inline void
increment_quic_cid_version_stats(
    struct lb_quic_packets_stats* quic_packets_stats,
    __u8 cid_version) {
  _Static_assert(
      offsetof(struct lb_quic_packets_stats, cid_v3) -
              offsetof(struct lb_quic_packets_stats, cid_v0) ==
          3 * sizeof(__u64),
      "cid_v0 to cid_v3 must be adjacent");
  // Not an if chain: clang 22+ turns one into an index of version - 1, which
  // verifiers before 6.8 can't bound.
  __u64* cid_v = (__u64*)((char*)quic_packets_stats +
                          offsetof(struct lb_quic_packets_stats, cid_v0));
  cid_v[cid_version & 0x3] += 1;
}

__attribute__((__always_inline__)) static inline int update_vip_lru_miss_stats(
    struct vip_definition* vip,
    struct packet_description* pckt,
    struct vip_meta* vip_info,
    bool is_ipv6) {
  // track the lru miss counter of vip in vip_miss_stats
  __u32 vip_miss_stats_key = 0;
  struct vip_definition* lru_miss_stat_vip =
      bpf_map_lookup_elem(&vip_miss_stats, &vip_miss_stats_key);
  if (!lru_miss_stat_vip) {
    return XDP_DROP;
  }
  bool address_match = (is_ipv6 &&
                        (lru_miss_stat_vip->vipv6[0] == vip->vipv6[0] &&
                         lru_miss_stat_vip->vipv6[1] == vip->vipv6[1] &&
                         lru_miss_stat_vip->vipv6[2] == vip->vipv6[2] &&
                         lru_miss_stat_vip->vipv6[3] == vip->vipv6[3])) ||
      (!is_ipv6 && lru_miss_stat_vip->vip == vip->vip);
  bool port_match = lru_miss_stat_vip->port == vip->port;
  bool proto_match = lru_miss_stat_vip->proto == vip->proto;
  bool vip_match = address_match && port_match && proto_match;
  if (vip_match) {
    __u32 lru_stats_key = pckt->real_index;
    __u32* lru_miss_stat = bpf_map_lookup_elem(&lru_miss_stats, &lru_stats_key);
    if (!lru_miss_stat) {
      return XDP_DROP;
    }
    *lru_miss_stat += 1;
  }
  return FURTHER_PROCESSING;
}

// compare the real index stored in the pckt(from server id based routing)
// with the real index in lru_map
// update the existing value if they don't match and check_only is false
__attribute__((__always_inline__)) static inline int
check_and_update_real_index_in_lru(
    struct packet_description* pckt,
    void* lru_map) {
  struct real_pos_lru* dst_lru = bpf_map_lookup_elem(lru_map, &pckt->flow);
  if (dst_lru) {
    if (dst_lru->pos == pckt->real_index) {
      return DST_MATCH_IN_LRU;
    } else {
      dst_lru->pos = pckt->real_index;
      return DST_MISMATCH_IN_LRU;
    }
  }
  __u64 cur_time;
  if (is_under_flood(&cur_time)) {
    return DST_NOT_FOUND_IN_LRU;
  }
  struct real_pos_lru new_dst_lru = {};
  new_dst_lru.pos = pckt->real_index;
  bpf_map_update_elem(lru_map, &pckt->flow, &new_dst_lru, BPF_ANY);
  return DST_NOT_FOUND_IN_LRU;
}

__attribute__((__always_inline__)) static inline void
incr_server_id_routing_stats(__u32 vip_num, bool newConn, bool misMatchInLRU) {
  struct lb_stats* per_vip_stats =
      bpf_map_lookup_elem(&server_id_stats, &vip_num);
  if (!per_vip_stats) {
    return;
  }
  if (newConn) {
    per_vip_stats->v1 += 1;
  }
  if (misMatchInLRU) {
    per_vip_stats->v2 += 1;
  }
}

__attribute__((__always_inline__)) static inline void incr_tcp_rst_lru_stats(
    bool routed_by_flow_state) {
  __u32 stats_key = MAX_VIPS + TCP_RST_LRU_CNTR;
  struct lb_stats* rst_stats = bpf_map_lookup_elem(&stats, &stats_key);
  if (!rst_stats) {
    return;
  }
  if (routed_by_flow_state) {
    rst_stats->v2 += 1;
  } else {
    rst_stats->v1 += 1;
  }
}

__attribute__((__always_inline__)) static inline int check_udp_flow_migration(
    struct real_definition** dst,
    struct packet_description* pckt,
    struct vip_meta* vip_info,
    struct vip_definition* vip) {
  __u64 cur_time;
  if (dst && pckt->flow.proto == IPPROTO_UDP &&
      vip_info->flags & F_UDP_FLOW_MIGRATION && !is_under_flood(&cur_time)) {
    // Check if the real is down using the vip_to_down_reals_map
    void* down_reals_map = bpf_map_lookup_elem(&vip_to_down_reals_map, vip);
    if (down_reals_map) {
      void* down_real = bpf_map_lookup_elem(down_reals_map, &pckt->real_index);
      if (down_real) {
        // If the real is in the map means is down, remove the destination so
        // it is re-hashed
        *dst = NULL;
        __u32 stats_key = MAX_VIPS + UDP_FLOW_MIGRATION_STATS;
        struct lb_stats* stats_data = bpf_map_lookup_elem(&stats, &stats_key);
        if (stats_data) {
          stats_data->v1 += 1;
        }
      }
    }
  }
  return FURTHER_PROCESSING;
}

__attribute__((__always_inline__)) static inline int
process_packet(struct xdp_md* xdp, __u64 nh_off, bool is_ipv6) {
  void* data = (void*)(long)xdp->data;
  void* data_end = (void*)(long)xdp->data_end;
  struct ctl_value* cval;
  struct real_definition* dst = NULL;
  struct packet_description pckt = {};
  struct vip_definition vip = {};
  struct vip_meta* vip_info;
  struct lb_stats* data_stats;
  __u64 iph_len;
  __u8 protocol;
  __u16 original_sport;

  int action;
  __u32 vip_num;
  __u32 mac_addr_pos = 0;
  __u16 pkt_bytes;
  __u64 th_off = 0;
  action = parse_l3_headers(
      &pckt, &protocol, nh_off, &th_off, &pkt_bytes, data, data_end, is_ipv6);
  if (action >= 0) {
    return action;
  }
#ifdef GUE_PTB_RELAY
  // handle_gue_ptb is not inlined, so only ICMP pays for the call
  if (protocol == (is_ipv6 ? IPPROTO_ICMPV6 : IPPROTO_ICMP)) {
    action = handle_gue_ptb(xdp, th_off, is_ipv6);
    if (action >= 0) {
      return action;
    }
  }
#endif // of GUE_PTB_RELAY
  action = handle_if_icmp(data, data_end, th_off, &pckt, protocol);
  if (action >= 0) {
    return action;
  }
  protocol = pckt.flow.proto;

#ifdef INLINE_DECAP_GENERIC
  /*
   * handle_if_icmp fills the description of an ICMP error from the packet it
   * quotes: the protocol and ports below are the quoted packet's, and whoever
   * sent the ICMP message wrote them. They say nothing about the headers of
   * the packet in hand, which are ICMP, so it is not an encapsulated packet
   * however they read. Decapsulating it would strip the ICMP header and leave
   * the sender's own bytes as a packet katran received.
   */
  const bool from_icmp = (pckt.flags & F_ICMP);
#endif // of INLINE_DECAP_GENERIC

#ifdef INLINE_DECAP_IPIP
  /* This is to workaround a verifier issue for 5.2.
   * The reason is that 5.2 verifier does not handle register
   * copy states properly while 5.6 handles properly.
   *
   * For the following source code:
   *   if (protocol == IPPROTO_IPIP || protocol == IPPROTO_IPV6) {
   *     ...
   *   }
   * llvm12 may generate the following simplified code sequence
   *   100  r5 = *(u8 *)(r9 +51)  // r5 is the protocol
   *   120  r4 = r5
   *   121  if r4 s> 0x10 goto target1
   *   122  *(u64 *)(r10 -184) = r5
   *   123  if r4 == 0x4 goto target2
   *   ...
   *   target2:
   *   150  r1 = *(u64 *)(r10 -184)
   *   151  if (r1 != 4) { __unreachable__}
   *
   * For the path 123->150->151, 5.6 correctly noticed
   * at insn 150: r4, r5, *(u64 *)(r10 -184) all have value 4.
   * while 5.2 has *(u64 *)(r10 -184) holding "r5" which could be
   * any value 0-255. In 5.2, "__unreachable" code is verified
   * and it caused verifier failure.
   */
  if (!from_icmp && protocol == IPPROTO_IPIP) {
    bool pass = true;
    __u32 decap_flags = 0;
    action = check_decap_dst(&pckt, is_ipv6, &pass, &decap_flags);
    if (action >= 0) {
      return action;
    }
    return process_encaped_ipip_pckt(
        &data, &data_end, xdp, &is_ipv6, &protocol, pass);
  } else if (!from_icmp && protocol == IPPROTO_IPV6) {
    bool pass = true;
    __u32 decap_flags = 0;
    action = check_decap_dst(&pckt, is_ipv6, &pass, &decap_flags);
    if (action >= 0) {
      return action;
    }
    return process_encaped_ipip_pckt(
        &data, &data_end, xdp, &is_ipv6, &protocol, pass);
  }
#endif // INLINE_DECAP_IPIP

  if (protocol == IPPROTO_TCP) {
    if (!parse_tcp(data, data_end, is_ipv6, &pckt)) {
      return XDP_DROP;
    }
  } else if (protocol == IPPROTO_UDP) {
    if (!parse_udp(data, data_end, is_ipv6, &pckt)) {
      return XDP_DROP;
    }
#ifdef INLINE_DECAP_GUE
    if (!from_icmp && pckt.flow.port16[1] == bpf_htons(GUE_DPORT)) {
      bool pass = true;
      __u32 decap_flags = 0;
      action = check_decap_dst(&pckt, is_ipv6, &pass, &decap_flags);
      if (action >= 0) {
        return action;
      }
      return process_encaped_gue_pckt(
          &data, &data_end, xdp, nh_off, is_ipv6, pass, decap_flags);
    }
#endif // of INLINE_DECAP_GUE
  } else {
    // send to tcp/ip stack
    return XDP_PASS;
  }

  vip_info = lookup_vip(&vip, &pckt.flow, is_ipv6);
  if (!vip_info) {
    return XDP_PASS;
  }

  __u64 pkt_data_len = PCKT_DATA_LEN(xdp);
  if (pkt_data_len > MAX_PCKT_SIZE) {
    REPORT_PACKET_TOOBIG(xdp, data, pkt_data_len, false);
#ifdef ICMP_TOOBIG_GENERATION
    __u32 stats_key = MAX_VIPS + ICMP_TOOBIG_CNTRS;
    data_stats = bpf_map_lookup_elem(&stats, &stats_key);
    if (!data_stats) {
      return XDP_DROP;
    }
    if (is_ipv6) {
      data_stats->v2 += 1;
    } else {
      data_stats->v1 += 1;
    }
    return send_icmp_too_big(
        xdp, is_ipv6, pkt_data_len, MAX_PCKT_SIZE - sizeof(struct ethhdr));
#else
    return XDP_DROP;
#endif
  }

  __u32 stats_key = MAX_VIPS + LRU_CNTRS;
  data_stats = bpf_map_lookup_elem(&stats, &stats_key);
  if (!data_stats) {
    return XDP_DROP;
  }

  // total packets
  data_stats->v1 += 1;

  if ((vip_info->flags & F_HASH_NO_SRC_PORT)) {
    // service, where diff src port, but same ip must go to the same real,
    // e.g. gfs
    pckt.flow.port16[0] = 0;
  }

  vip_num = vip_info->vip_num;
  __u32 cpu_num = bpf_get_smp_processor_id();
  void* lru_map = bpf_map_lookup_elem(&lru_mapping, &cpu_num);
  if (!lru_map) {
    lru_map = &fallback_cache;
    __u32 lru_stats_key = MAX_VIPS + FALLBACK_LRU_CNTR;
    struct lb_stats* lru_stats = bpf_map_lookup_elem(&stats, &lru_stats_key);
    if (!lru_stats) {
      return XDP_DROP;
    }
    // We were not able to retrieve per cpu/core lru and falling back to
    // default one. This counter should never be anything except 0 in prod.
    // We are going to use it for monitoring.
    lru_stats->v1 += 1;
  }

  // Lookup dst based on id in packet
  if ((vip_info->flags & F_QUIC_VIP)) {
    bool is_icmp = (pckt.flags & F_ICMP);
    if (is_icmp) {
      // as per rfc792, the "Destination Unreachable Message" has the internet
      // header plus the first 64 bits of the original datagram's data. So it is
      // not guaranteed to have a complete quic header in icmp messages. also if
      // the quic header from the original datagram is a short header, it has no
      // server generated connection id which can be used for routing.
      // fallback to CH to route quic icmp messages.
      __u32 stats_key = MAX_VIPS + QUIC_ICMP_STATS;
      struct lb_stats* data_stats = bpf_map_lookup_elem(&stats, &stats_key);
      if (!data_stats) {
        return XDP_DROP;
      }
      data_stats->v1 += 1;
      // collect the number of quic icmp messages server would ignore
      if (ignorable_quic_icmp_code(data, data_end, is_ipv6)) {
        data_stats->v2 += 1;
      }
    } else {
      __u32 quic_packets_stats_key = 0;
      struct lb_quic_packets_stats* quic_packets_stats =
          bpf_map_lookup_elem(&quic_stats_map, &quic_packets_stats_key);
      if (!quic_packets_stats) {
        return XDP_DROP;
      }
      struct quic_parse_result qpr = parse_quic(data, data_end, is_ipv6, &pckt);
      if (qpr.server_id > 0) {
        // server_id is expected to always be positive. get a server id from
        // quic packet
        increment_quic_cid_version_stats(quic_packets_stats, qpr.cid_version);
        __u32 key = qpr.server_id;
        __u32* real_pos = bpf_map_lookup_elem(&server_id_map, &key);
        if (real_pos) {
          // get a real position for the server id
          key = *real_pos;
          if (key == 0) {
            // pos 0 means the entry for the server id is not initialized.
            // fallback to ch
            quic_packets_stats->cid_invalid_server_id += 1;
            quic_packets_stats->cid_invalid_server_id_sample = qpr.server_id;
            quic_packets_stats->ch_routed += 1;
          } else {
            pckt.real_index = key;
            dst = bpf_map_lookup_elem(&reals, &key);
            if (!dst) {
              // fail to find a real server with the real pos, drop the packet
              quic_packets_stats->cid_unknown_real_dropped += 1;
              REPORT_QUIC_PACKET_DROP_NO_REAL(xdp, data, pkt_data_len, false);
              return XDP_DROP;
            }
            int res = check_and_update_real_index_in_lru(&pckt, lru_map);
            if (res == DST_MATCH_IN_LRU) {
              quic_packets_stats->dst_match_in_lru += 1;
            } else if (res == DST_MISMATCH_IN_LRU) {
              quic_packets_stats->dst_mismatch_in_lru += 1;
              incr_server_id_routing_stats(
                  vip_num, /* new conn */ false, /* mismatch in lru */ true);
            } else {
              /* DST_NOT_FOUND_IN_LRU */
              quic_packets_stats->dst_not_found_in_lru += 1;
            }
            quic_packets_stats->cid_routed += 1;
          }
        } else {
          // cannot get a real pos with the server id, fallback to ch
          quic_packets_stats->cid_invalid_server_id += 1;
          quic_packets_stats->cid_invalid_server_id_sample = qpr.server_id;
          quic_packets_stats->ch_routed += 1;
        }
      } else if (!qpr.is_initial) {
        // cannot get a server id from quic packet, fallback to ch
        if (qpr.server_id == 0) {
          // only a connection id that parsed to a literal 0; every other
          // failure leaves server_id at FURTHER_PROCESSING (-1)
          quic_packets_stats->cid_server_id_zero += 1;
        }
        quic_packets_stats->ch_routed += 1;
      } else {
        quic_packets_stats->cid_initial += 1;
        incr_server_id_routing_stats(
            vip_num, /* new conn */ true, /* mismatch in lru */ false);
      }
    }
  }
#ifdef UDP_STABLE_ROUTING
  if (pckt.flow.proto == IPPROTO_UDP &&
      vip_info->flags & F_UDP_STABLE_ROUTING_VIP) {
    process_udp_stable_routing(data, data_end, &dst, &pckt, is_ipv6);
  }
#endif // UDP_STABLE_ROUTING

  // save the original sport before making real selection, possibly changing its
  // value.
  original_sport = pckt.flow.port16[0];

  if (!dst) {
#ifdef TCP_SERVER_ID_ROUTING
    // First try to lookup dst in the tcp_hdr_opt (if enabled)
    if (pckt.flow.proto == IPPROTO_TCP) {
      __u32 tpr_packets_stats_key = 0;
      struct lb_tpr_packets_stats* tpr_packets_stats =
          bpf_map_lookup_elem(&tpr_stats_map, &tpr_packets_stats_key);
      if (!tpr_packets_stats) {
        return XDP_DROP;
      }

      if (pckt.flags & F_SYN_SET) {
        tpr_packets_stats->tcp_syn += 1;
        incr_server_id_routing_stats(
            vip_num, /* new conn */ true, /* mismatch in lru */ false);
      } else {
        __u32 sid_err = TPR_SID_ERR_NONE;
        __u32 sid_value = 0;
        if (tcp_hdr_opt_lookup(
                xdp, is_ipv6, &dst, &pckt, &sid_err, &sid_value) ==
            FURTHER_PROCESSING) {
          if (sid_err == TPR_SID_ERR_ZERO) {
            tpr_packets_stats->sid_zero += 1;
          } else if (sid_err == TPR_SID_ERR_INVALID) {
            tpr_packets_stats->sid_invalid += 1;
            tpr_packets_stats->sid_invalid_sample = sid_value;
          } else if (sid_err == TPR_SID_ERR_UNKNOWN_REAL) {
            tpr_packets_stats->sid_unknown_real += 1;
          }
          tpr_packets_stats->ch_routed += 1;
        } else {
          // update this routing decision in the lru_map as well
          if (lru_map && !(vip_info->flags & F_LRU_BYPASS)) {
            int res = check_and_update_real_index_in_lru(&pckt, lru_map);
            if (res == DST_MISMATCH_IN_LRU) {
              tpr_packets_stats->dst_mismatch_in_lru += 1;
              incr_server_id_routing_stats(
                  vip_num, /* new conn */ false, /* mismatch in lru */ true);
            }
          }
          tpr_packets_stats->sid_routed += 1;
        }
      }
    }
#endif // TCP_SERVER_ID_ROUTING

    // Next, try to lookup dst in the lru_cache
    if (!dst && !(pckt.flags & F_SYN_SET) &&
        !(vip_info->flags & F_LRU_BYPASS)) {
      connection_table_lookup(&dst, &pckt, lru_map, /*isGlobalLru=*/false);
    }

#ifdef GLOBAL_LRU_LOOKUP
    if (!dst && !(pckt.flags & F_SYN_SET) && vip_info->flags & F_GLOBAL_LRU) {
      int global_lru_lookup_result =
          perform_global_lru_lookup(&dst, &pckt, cpu_num, vip_info, is_ipv6);
      if (global_lru_lookup_result >= 0) {
        return global_lru_lookup_result;
      }
    }
#endif // GLOBAL_LRU_LOOKUP

    check_udp_flow_migration(&dst, &pckt, vip_info, &vip);

    // if dst is not found, route via consistent-hashing of the flow.
    if (!dst) {
      if (pckt.flow.proto == IPPROTO_TCP) {
        __u32 lru_stats_key = MAX_VIPS + LRU_MISS_CNTR;
        struct lb_stats* lru_stats =
            bpf_map_lookup_elem(&stats, &lru_stats_key);
        if (!lru_stats) {
          return XDP_DROP;
        }
        if (pckt.flags & F_SYN_SET) {
          // miss because of new tcp session
          lru_stats->v1 += 1;
        } else {
          // miss of non-syn tcp packet. could be either because of LRU
          // trashing or because another katran is restarting and all the
          // sessions have been reshuffled
          REPORT_TCP_NONSYN_LRUMISS(xdp, data, pkt_data_len, false);
          // get_packet_dst never inserts RSTs, so stray RSTs (e.g. from health
          // checks) would count on every packet; they get their own counter.
          // A flow that lost its LRU entry still counts on its first non-RST
          // packet.
          if (pckt.flags & F_RST_SET) {
            incr_tcp_rst_lru_stats(/*routed_by_flow_state=*/false);
          } else {
            lru_stats->v2 += 1;
          }
        }
      }
      if (!get_packet_dst(&dst, &pckt, vip_info, is_ipv6, lru_map)) {
        return XDP_DROP;
      }

      // track the lru miss counter of vip in vip_miss_stats
      if (update_vip_lru_miss_stats(&vip, &pckt, vip_info, is_ipv6) >= 0) {
        return XDP_DROP;
      }

      // lru misses (either new connection or lru is full and starts to trash)
      data_stats->v2 += 1;
    } else if (pckt.flags & F_RST_SET) {
      incr_tcp_rst_lru_stats(/*routed_by_flow_state=*/true);
    }
  }

  cval = bpf_map_lookup_elem(&ctl_array, &mac_addr_pos);

  if (!cval) {
    return XDP_DROP;
  }

  data_stats = bpf_map_lookup_elem(&stats, &vip_num);
  if (!data_stats) {
    return XDP_DROP;
  }
  data_stats->v1 += 1;
  data_stats->v2 += pkt_bytes;

  // per real statistics
  data_stats = bpf_map_lookup_elem(&reals_stats, &pckt.real_index);
  if (!data_stats) {
    return XDP_DROP;
  }
  data_stats->v1 += 1;
  data_stats->v2 += pkt_bytes;
#ifdef LOCAL_DELIVERY_OPTIMIZATION
  if ((vip_info->flags & F_LOCAL_VIP) && (dst->flags & F_LOCAL_REAL)) {
    return XDP_PASS;
  }
#endif
  // restore the original sport value to use it as a seed for the GUE sport
  pckt.flow.port16[0] = original_sport;
  if (dst->flags & F_IPV6) {
    if (!PCKT_ENCAP_V6(xdp, cval, is_ipv6, &pckt, dst, pkt_bytes)) {
      __u32 encap_fail_key = MAX_VIPS + ENCAP_FAIL_CNTR;
      data_stats = bpf_map_lookup_elem(&stats, &encap_fail_key);
      if (data_stats) {
        data_stats->v2 += 1;
      }
      return XDP_DROP;
    }
  } else {
    if (!PCKT_ENCAP_V4(xdp, cval, &pckt, dst, pkt_bytes)) {
      __u32 encap_fail_key = MAX_VIPS + ENCAP_FAIL_CNTR;
      data_stats = bpf_map_lookup_elem(&stats, &encap_fail_key);
      if (data_stats) {
        data_stats->v1 += 1;
      }
      return XDP_DROP;
    }
  }

  return XDP_TX;
}

SEC(PROG_SEC_NAME)
int balancer_ingress(struct xdp_md* ctx) {
  void* data = (void*)(long)ctx->data;
  void* data_end = (void*)(long)ctx->data_end;
  struct ethhdr* eth = data;
  __u32 eth_proto;
  __u32 nh_off;
  nh_off = sizeof(struct ethhdr);
  __u64 data_len = PCKT_DATA_LEN(ctx);
  struct lb_stats* data_stats;
  __u32 stats_key;

  if (data + nh_off > data_end) {
    // bogus packet, len less than minimum ethernet frame size
    return XDP_DROP;
  }

  stats_key = MAX_VIPS + XDP_TOTAL_CNTR;
  data_stats = bpf_map_lookup_elem(&stats, &stats_key);
  if (!data_stats) {
    return XDP_DROP;
  }
  data_stats->v1 += 1;
  data_stats->v2 += data_len;

  eth_proto = eth->h_proto;

  int action;
  if (eth_proto == BE_ETH_P_IP) {
    action = process_packet(ctx, nh_off, false);
  } else if (eth_proto == BE_ETH_P_IPV6) {
    action = process_packet(ctx, nh_off, true);
  } else {
    // pass to tcp/ip stack
    action = XDP_PASS;
  }

  if (action == XDP_PASS) {
    stats_key = MAX_VIPS + XDP_PASS_CNTR;
  } else if (action == XDP_DROP) {
    stats_key = MAX_VIPS + XDP_DROP_CNTR;
  } else if (action == XDP_TX) {
    stats_key = MAX_VIPS + XDP_TX_CNTR;
  }

  data_stats = bpf_map_lookup_elem(&stats, &stats_key);
  if (!data_stats) {
    return XDP_DROP;
  }
  data_stats->v1 += 1;
  data_stats->v2 += data_len;
  return action;
}

char _license[] SEC("license") = "GPL";
