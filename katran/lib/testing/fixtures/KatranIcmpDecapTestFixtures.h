// clang-format off

/* Copyright (c) Meta Platforms, Inc. and its affiliates. All Rights Reserved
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

#pragma once
#include <vector>
#include "katran/lib/testing/tools/PacketAttributes.h"
#include "katran/lib/testing/tools/PacketBuilder.h"

/**
 * An ICMP error carries a quoted packet, and katran fills the packet
 * description from that quote: the flow is the quoted flow inverted, and the
 * protocol and ports are the quoted packet's. The description therefore says
 * nothing about the headers of the packet in hand, which are ICMP.
 *
 * These fixtures hold an ICMP error against each decapsulation path, with the
 * quoted packet shaped so that the quoted protocol or port is the one the path
 * triggers on. A decapsulation path which acts on them strips the ICMP header
 * and treats what follows, the sender's own quoted bytes, as a packet katran
 * received.
 *
 * Run against a flavor with INLINE_DECAP_GUE and INLINE_DECAP_IPIP; the decap
 * destination is 10.0.13.38 and fc00:1404::1 (see KatranIcmpDecapTests.cpp).
 */

namespace katran {
namespace testing {

inline const std::vector<::katran::PacketAttributes> icmpDecapTestFixtures = {
  //1
  {
    .description = "v4 ICMP frag-needed quoting a UDP packet sent from the GUE port",
    .expectedReturnValue = "XDP_PASS",
    .inputPacketBuilder = katran::testing::PacketBuilder::newPacket()
        .Eth("0x1", "0x2")
        .IPv4("192.168.100.1", "10.200.1.1")
        .ICMP(ICMPv4Header::DEST_UNREACH, ICMPv4Header::FRAG_NEEDED, 1400,
              katran::testing::PacketBuilder::newPacket()
                  .IPv4("10.0.13.38", "10.200.1.1")
                  .UDP(9886, 80)
                  .payload("katran test pkt")),
    .expectedOutputPacketBuilder = katran::testing::PacketBuilder::newPacket()
        .Eth("0x1", "0x2")
        .IPv4("192.168.100.1", "10.200.1.1")
        .ICMP(ICMPv4Header::DEST_UNREACH, ICMPv4Header::FRAG_NEEDED, 1400,
              katran::testing::PacketBuilder::newPacket()
                  .IPv4("10.0.13.38", "10.200.1.1")
                  .UDP(9886, 80)
                  .payload("katran test pkt"))
  },
  //2
  {
    .description = "v4 ICMP frag-needed quoting a UDP packet sent from a port which is not the GUE port",
    .expectedReturnValue = "XDP_PASS",
    .inputPacketBuilder = katran::testing::PacketBuilder::newPacket()
        .Eth("0x1", "0x2")
        .IPv4("192.168.100.1", "10.200.1.1")
        .ICMP(ICMPv4Header::DEST_UNREACH, ICMPv4Header::FRAG_NEEDED, 1400,
              katran::testing::PacketBuilder::newPacket()
                  .IPv4("10.0.13.38", "10.200.1.1")
                  .UDP(9887, 80)
                  .payload("katran test pkt")),
    .expectedOutputPacketBuilder = katran::testing::PacketBuilder::newPacket()
        .Eth("0x1", "0x2")
        .IPv4("192.168.100.1", "10.200.1.1")
        .ICMP(ICMPv4Header::DEST_UNREACH, ICMPv4Header::FRAG_NEEDED, 1400,
              katran::testing::PacketBuilder::newPacket()
                  .IPv4("10.0.13.38", "10.200.1.1")
                  .UDP(9887, 80)
                  .payload("katran test pkt"))
  },
  //3
  {
    .description = "v6 ICMP packet-too-big quoting a UDP packet sent from the GUE port",
    .expectedReturnValue = "XDP_PASS",
    .inputPacketBuilder = katran::testing::PacketBuilder::newPacket()
        .Eth("0x1", "0x2")
        .IPv6("100::64", "fc00:1::1")
        .ICMPv6(ICMPv6Header::PACKET_TOO_BIG, 0, 1400,
              katran::testing::PacketBuilder::newPacket()
                  .IPv6("fc00:1404::1", "fc00:1::1")
                  .UDP(9886, 80)
                  .payload("katran test pkt")),
    .expectedOutputPacketBuilder = katran::testing::PacketBuilder::newPacket()
        .Eth("0x1", "0x2")
        .IPv6("100::64", "fc00:1::1")
        .ICMPv6(ICMPv6Header::PACKET_TOO_BIG, 0, 1400,
              katran::testing::PacketBuilder::newPacket()
                  .IPv6("fc00:1404::1", "fc00:1::1")
                  .UDP(9886, 80)
                  .payload("katran test pkt"))
  },
  //4
  {
    .description = "v4 ICMP frag-needed quoting an IPIP packet katran sent",
    .expectedReturnValue = "XDP_PASS",
    .inputPacketBuilder = katran::testing::PacketBuilder::newPacket()
        .Eth("0x1", "0x2")
        .IPv4("192.168.100.1", "10.0.13.38")
        .ICMP(ICMPv4Header::DEST_UNREACH, ICMPv4Header::FRAG_NEEDED, 1400,
              katran::testing::PacketBuilder::newPacket()
                  .IPv4("10.0.13.38", "10.0.0.3")
                  .IPv4("10.200.1.1", "192.168.1.1")
                  .TCP(80, 31337, 0, 0, 8192, TH_ACK)
                  .payload("katran test pkt")),
    .expectedOutputPacketBuilder = katran::testing::PacketBuilder::newPacket()
        .Eth("0x1", "0x2")
        .IPv4("192.168.100.1", "10.0.13.38")
        .ICMP(ICMPv4Header::DEST_UNREACH, ICMPv4Header::FRAG_NEEDED, 1400,
              katran::testing::PacketBuilder::newPacket()
                  .IPv4("10.0.13.38", "10.0.0.3")
                  .IPv4("10.200.1.1", "192.168.1.1")
                  .TCP(80, 31337, 0, 0, 8192, TH_ACK)
                  .payload("katran test pkt"))
  },
};

/**
 * The same ICMPv6 error against a flavor whose only decapsulation path is GUE
 * and which also checks the destination (INLINE_DECAP_GUE with
 * DECAP_STRICT_DESTINATION), the combination the edge flavors are built with.
 * The quoted packet's source is the decapsulation destination, so the quote
 * clears that check too.
 */
inline const std::vector<::katran::PacketAttributes> icmpDecapStrictTestFixtures = {
  //1
  {
    .description = "v6 ICMP packet-too-big quoting a UDP packet from the decap destination and the GUE port",
    .expectedReturnValue = "XDP_PASS",
    .inputPacketBuilder = katran::testing::PacketBuilder::newPacket()
        .Eth("0x1", "0x2")
        .IPv6("100::64", "fc00:1::1")
        .ICMPv6(ICMPv6Header::PACKET_TOO_BIG, 0, 1400,
              katran::testing::PacketBuilder::newPacket()
                  .IPv6("fc00:1404::1", "fc00:1::1")
                  .UDP(9886, 80)
                  .payload("katran test pkt")),
    .expectedOutputPacketBuilder = katran::testing::PacketBuilder::newPacket()
        .Eth("0x1", "0x2")
        .IPv6("100::64", "fc00:1::1")
        .ICMPv6(ICMPv6Header::PACKET_TOO_BIG, 0, 1400,
              katran::testing::PacketBuilder::newPacket()
                  .IPv6("fc00:1404::1", "fc00:1::1")
                  .UDP(9886, 80)
                  .payload("katran test pkt"))
  },
};

} // namespace testing
} // namespace katran
