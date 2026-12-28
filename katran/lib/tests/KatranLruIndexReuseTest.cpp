/* Copyright (C) 2018-present, Facebook, Inc.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; version 2 of the License.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program; if not, write to the Free Software Foundation, Inc.,
 * 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.
 */

#include <arpa/inet.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "katran/lib/BpfAdapter.h"
#include "katran/lib/KatranLb.h"

namespace katran {
namespace {

constexpr const char* kClient = "10.0.0.2";
constexpr const char* kVip1 = "10.100.0.1";
constexpr const char* kVip2 = "10.100.0.2";
constexpr const char* kVip3 = "10.100.0.3";
constexpr const char* kR1 = "10.2.1.2";
constexpr const char* kR2 = "10.2.2.2";
constexpr const char* kR3 = "10.2.3.2";
constexpr const char* kR4 = "10.2.4.2";
// maxReals (4096) - the reserved index 0 - the 3 reals in use
constexpr int kChurn = 4092;

uint16_t ipCsum(const uint8_t* p, int len) {
  uint32_t s = 0;
  for (int i = 0; i < len; i += 2) {
    s += (p[i] << 8) | p[i + 1];
  }
  while (s >> 16) {
    s = (s & 0xffff) + (s >> 16);
  }
  return htons(~s & 0xffff);
}

// Ethernet + IPv4 + TCP (SYN or PSH|ACK) or UDP, with a 5 byte payload.
std::vector<uint8_t>
packet(bool udp, bool syn, const char* dst, uint16_t sport, uint16_t dport) {
  const int l4 = udp ? 8 : 20, payload = 5;
  std::vector<uint8_t> p(14 + 20 + l4 + payload, 0);
  uint8_t* eth = p.data();
  memcpy(eth, "\x02\x00\x00\x00\x00\x01", 6); // dst
  memcpy(eth + 6, "\x02\x00\x00\x00\x00\x02", 6); // src
  eth[12] = 0x08; // IPv4
  uint8_t* ip = eth + 14;
  ip[0] = 0x45;
  uint16_t tot = htons(20 + l4 + payload);
  memcpy(ip + 2, &tot, 2);
  ip[8] = 64; // TTL
  ip[9] = udp ? 17 : 6;
  inet_pton(AF_INET, kClient, ip + 12);
  inet_pton(AF_INET, dst, ip + 16);
  uint16_t c = ipCsum(ip, 20);
  memcpy(ip + 10, &c, 2);
  uint8_t* l = ip + 20;
  uint16_t sp = htons(sport), dp = htons(dport);
  memcpy(l, &sp, 2);
  memcpy(l + 2, &dp, 2);
  if (udp) {
    uint16_t ul = htons(8 + payload);
    memcpy(l + 4, &ul, 2);
  } else {
    l[12] = 5 << 4; // data offset
    l[13] = syn ? 0x02 : 0x18; // SYN, or PSH|ACK
    l[14] = 0xff; // window
  }
  memcpy(l + l4, "hello", payload);
  return p;
}

// Runs the packet through the XDP program and returns the outer destination
// address of the IPIP packet, or an empty string if it was not encapsulated.
std::string run(int progFd, std::vector<uint8_t> in) {
  uint8_t out[512];
  uint32_t outSize = 0, ret = 0;
  int res = BpfAdapter::testXdpProg(
      progFd, 1, in.data(), in.size(), out, &outSize, &ret);
  if (res < 0 || ret != 3 /* XDP_TX */) {
    return "";
  }
  if (outSize < 14 + 20 || out[14 + 9] != 4 /* IPPROTO_IPIP */) {
    return "";
  }
  char a[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, out + 14 + 16, a, sizeof(a));
  return a;
}

VipKey vip(const char* addr, bool udp) {
  VipKey v;
  v.address = addr;
  v.port = udp ? 53 : 80;
  v.proto = udp ? IPPROTO_UDP : IPPROTO_TCP;
  return v;
}

bool modify(KatranLb& lb, ModifyAction a, const char* real, const VipKey& v) {
  NewReal r{};
  r.address = real;
  r.weight = 1;
  return lb.modifyRealsForVip(a, {r}, v);
}

// A flow that was cached against a real index must not follow that index to the
// next real that gets it. The LRUs store only `pos`, so when a freed index is
// reused the cached flow would otherwise be encapsulated to a real of a
// different VIP.
void runIndexReuseCase(bool udp) {
  // TestMain already called folly::Init for us.
  KatranConfig config;
  config.mainInterface = "lo";
  config.v4TunInterface = "lo";
  config.v6TunInterface = "lo";
  config.balancerProgPath =
      std::string(KATRAN_BPF_DIR) + "/balancer_test.bpf.o";
  config.defaultMac = {0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xAF};
  config.enableHc = false;
  config.useRootMap = false;
  config.katranSrcV4 = "10.0.13.37";
  config.katranSrcV6 = "fc00:2307::1337";

  KatranLb lb(config, std::make_unique<BpfAdapter>(config.memlockUnlimited));
  lb.loadBpfProgs();
  int prog = lb.getKatranProgFd();

  auto v1 = vip(kVip1, udp), v2 = vip(kVip2, udp), v3 = vip(kVip3, udp);
  ASSERT_TRUE(lb.addVip(v1));
  ASSERT_TRUE(lb.addVip(v2));
  ASSERT_TRUE(lb.addVip(v3));
  ASSERT_TRUE(modify(lb, ModifyAction::ADD, kR1, v1));
  ASSERT_TRUE(modify(lb, ModifyAction::ADD, kR2, v1));
  ASSERT_TRUE(modify(lb, ModifyAction::ADD, kR4, v2));

  // find a source port of a VIP1 flow that hashes to R1, then let its first
  // packet create the LRU entry
  uint16_t sport = 0;
  for (uint16_t p = 40000; p < 41000; p++) {
    if (run(prog, packet(udp, !udp, kVip1, p, v1.port)) == kR1) {
      sport = p;
      break;
    }
  }
  ASSERT_NE(sport, 0) << "no source port of " << kVip1 << " hashed to " << kR1;
  auto next = [&] {
    return run(prog, packet(udp, false, kVip1, sport, v1.port));
  };

  ASSERT_EQ(next(), kR1) << "the flow was not established on R1";

  // R1 leaves VIP1. Existing flows stay on it until the index is reused (#80).
  auto r1Index = lb.getIndexForReal(kR1);
  ASSERT_TRUE(modify(lb, ModifyAction::DEL, kR1, v1));
  EXPECT_EQ(next(), kR1)
      << "a deleted real was dropped before its index was reused";

  // churn the free list so the next real added reuses R1's index
  std::vector<NewReal> rs;
  for (int i = 0; i < kChurn; i++) {
    NewReal r{};
    r.address =
        "10.250." + std::to_string(i / 250) + "." + std::to_string(i % 250 + 1);
    r.weight = 1;
    rs.push_back(r);
  }
  ASSERT_TRUE(lb.modifyRealsForVip(ModifyAction::ADD, rs, v3));
  ASSERT_TRUE(lb.modifyRealsForVip(ModifyAction::DEL, rs, v3));

  // R3 belongs to VIP2 and takes R1's old index
  ASSERT_TRUE(modify(lb, ModifyAction::ADD, kR3, v2));
  ASSERT_EQ(lb.getIndexForReal(kR3), r1Index)
      << "the test did not force an index reuse";

  // the cached flow must not follow the index to a real of another VIP
  EXPECT_NE(next(), kR3) << "a flow of VIP1 was sent to a real of VIP2";
  EXPECT_EQ(next(), kR2) << "the flow was not rehashed onto its own VIP's ring";
}

TEST(LruIndexReuseTest, TcpFlowDoesNotFollowAReusedIndex) {
  runIndexReuseCase(/*udp=*/false);
}

TEST(LruIndexReuseTest, UdpFlowDoesNotFollowAReusedIndex) {
  runIndexReuseCase(/*udp=*/true);
}

} // namespace
} // namespace katran
