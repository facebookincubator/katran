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

#include <gtest/gtest.h>
#include <algorithm>
#include <iostream>

#include "katran/lib/Vip.h"

namespace katran {

class VipTestF : public ::testing::Test {
 protected:
  VipTestF()
      : vip1(1),
        vip2(2, 0, kDefaultChRingSize, HashFunction::MaglevV2),
        reals(100) {}

  void SetUp() override {
    UpdateReal ureal;
    ureal.action = ModifyAction::ADD;

    for (int i = 0; i < 100; i++) {
      ureal.updatedReal.num = i;
      ureal.updatedReal.weight = 10;
      ureal.updatedReal.hash = i;
      reals[i] = ureal;
    }
  }

  Vip vip1;
  Vip vip2;
  std::vector<UpdateReal> reals;
};

TEST_F(VipTestF, testBatchUpdateReals) {
  // new ch ring, the size of the delta is equal to ring_size
  auto delta = vip1.batchRealsUpdate(reals);
  auto delta2 = vip2.batchRealsUpdate(reals);
  ASSERT_EQ(delta.size(), vip1.getChRingSize());
  ASSERT_EQ(delta2.size(), vip2.getChRingSize());

  // same batch of reals w/ same actions shouldn't generate any delta
  delta = vip1.batchRealsUpdate(reals);
  delta2 = vip2.batchRealsUpdate(reals);
  ASSERT_EQ(delta.size(), 0);
  ASSERT_EQ(delta2.size(), 0);

  delta = vip1.delReal(0);
  delta2 = vip2.delReal(0);
  ASSERT_EQ(delta.size(), 1009);
  ASSERT_EQ(delta2.size(), 1020);
}

TEST_F(VipTestF, testBatchUpdateRealsWeight) {
  // new ch ring, the size of the delta is equal to ring_size
  auto delta = vip1.batchRealsUpdate(reals);
  auto delta2 = vip2.batchRealsUpdate(reals);
  ASSERT_EQ(delta.size(), vip1.getChRingSize());
  ASSERT_EQ(delta2.size(), vip2.getChRingSize());

  // same batch of reals w/ same actions shouldn't generate any delta
  delta = vip1.batchRealsUpdate(reals);
  delta2 = vip2.batchRealsUpdate(reals);
  ASSERT_EQ(delta.size(), 0);
  ASSERT_EQ(delta2.size(), 0);

  for (auto& real : reals) {
    real.updatedReal.weight = 13;
  }

  delta = vip1.batchRealsUpdate(reals);
  delta2 = vip2.batchRealsUpdate(reals);
  ASSERT_EQ(delta.size(), 17);
  ASSERT_EQ(delta2.size(), 0);

  reals[0] = UpdateReal{ModifyAction::ADD, {0, 26, 0}};
  delta = vip1.batchRealsUpdate(reals);
  delta2 = vip2.batchRealsUpdate(reals);
  ASSERT_EQ(delta.size(), 109);
  ASSERT_EQ(delta2.size(), 1013);
}

TEST(VipTest, testAddRemoveReal) {
  Vip vip1(1);
  Endpoint real;
  real.num = 0;
  real.weight = 1;
  real.hash = 0;
  auto delta = vip1.addReal(real);
  ASSERT_EQ(delta.size(), vip1.getChRingSize());
  real.num = 1;
  real.hash = 1;
  delta = vip1.addReal(real);
  ASSERT_EQ(delta.size(), 32768);
  delta = vip1.delReal(1);
  ASSERT_EQ(delta.size(), 32768);
  // removing non-existing real
  delta = vip1.delReal(1);
  ASSERT_EQ(delta.size(), 0);
}

TEST_F(VipTestF, testGetRealsAndWeight) {
  vip1.batchRealsUpdate(reals);
  auto endpoints = vip1.getRealsAndWeight();
  ASSERT_EQ(endpoints.size(), 100);
  for (auto& real : endpoints) {
    ASSERT_EQ(real.weight, 10);
  }
}

TEST_F(VipTestF, testGetReals) {
  auto delta = vip1.batchRealsUpdate(reals);
  auto vip_reals = vip1.getReals();
  ASSERT_EQ(vip_reals.size(), 100);
  ASSERT_EQ(delta.size(), 65537);
  delta = vip1.batchRealsUpdate(reals);
  ASSERT_EQ(delta.size(), 0);
  delta = vip1.recalculateHashRing();
  ASSERT_EQ(delta.size(), 0);
}

TEST(VipTest, VipFlagsSetUnsetClear) {
  Vip vip(1, 0);
  EXPECT_EQ(vip.getVipFlags(), 0u);

  vip.setVipFlags(0b0011);
  EXPECT_EQ(vip.getVipFlags(), 0b0011u);

  vip.setVipFlags(0b0100);
  EXPECT_EQ(vip.getVipFlags(), 0b0111u);

  vip.unsetVipFlags(0b0010);
  EXPECT_EQ(vip.getVipFlags(), 0b0101u);

  vip.clearVipFlags();
  EXPECT_EQ(vip.getVipFlags(), 0u);
}

TEST(VipTest, ZeroWeightRealExcludedFromHashRing) {
  Vip vip(1);
  UpdateReal add0{}, add1{};

  add0.action = ModifyAction::ADD;
  add0.updatedReal.num = 0;
  add0.updatedReal.weight = 5;
  add0.updatedReal.hash = 0;

  add1.action = ModifyAction::ADD;
  add1.updatedReal.num = 1;
  add1.updatedReal.weight = 5;
  add1.updatedReal.hash = 1;

  std::vector<UpdateReal> both = {add0, add1};
  vip.batchRealsUpdate(both);

  UpdateReal zeroWeight{};
  zeroWeight.action = ModifyAction::ADD;
  zeroWeight.updatedReal.num = 0;
  zeroWeight.updatedReal.weight = 0;
  zeroWeight.updatedReal.hash = 0;

  std::vector<UpdateReal> update = {zeroWeight};
  auto delta = vip.batchRealsUpdate(update);

  // Real 0 weight dropped to 0 — excluded from ring, positions redistributed to
  // real 1
  EXPECT_GT(delta.size(), 0u);
  // Both entries still tracked in reals_ map
  EXPECT_EQ(vip.getReals().size(), 2u);
}

TEST(VipTest, RecalculateHashRingKeepsZeroWeightRealOut) {
  Vip vip(1);
  UpdateReal ureal{};
  ureal.action = ModifyAction::ADD;
  std::vector<UpdateReal> adds;
  for (int i = 0; i < 2; i++) {
    ureal.updatedReal.num = i;
    ureal.updatedReal.weight = 5;
    ureal.updatedReal.hash = i;
    adds.push_back(ureal);
  }
  vip.batchRealsUpdate(adds);

  ureal.updatedReal.num = 0;
  ureal.updatedReal.weight = 0;
  ureal.updatedReal.hash = 0;
  std::vector<UpdateReal> drain = {ureal};
  vip.batchRealsUpdate(drain);

  EXPECT_TRUE(vip.recalculateHashRing().empty());
}

void expectWholeRingUnmapped(
    const Vip& vip,
    const std::vector<RealPos>& delta) {
  ASSERT_EQ(delta.size(), vip.getChRingSize());
  EXPECT_TRUE(std::all_of(delta.begin(), delta.end(), [](const RealPos& p) {
    return p.real == kUnmappedRealNum;
  }));
}

TEST(VipTest, DrainingLastActiveRealUnmapsRing) {
  Vip vip(1);
  UpdateReal ureal{};
  ureal.action = ModifyAction::ADD;
  std::vector<UpdateReal> adds;
  for (int i = 1; i <= 2; i++) {
    ureal.updatedReal.num = i;
    ureal.updatedReal.weight = 5;
    ureal.updatedReal.hash = i;
    adds.push_back(ureal);
  }
  vip.batchRealsUpdate(adds);

  std::vector<UpdateReal> drainFirst = {adds[0]};
  drainFirst[0].updatedReal.weight = 0;
  vip.batchRealsUpdate(drainFirst);

  std::vector<UpdateReal> drainLast = {adds[1]};
  drainLast[0].updatedReal.weight = 0;
  expectWholeRingUnmapped(vip, vip.batchRealsUpdate(drainLast));
  EXPECT_TRUE(vip.recalculateHashRing().empty());
}

TEST(VipTest, DeletingLastRealUnmapsRing) {
  Vip vip(1);
  vip.addReal(Endpoint{1, 5, 1});
  expectWholeRingUnmapped(vip, vip.delReal(1));
}

TEST(VipTest, MixedAddDelInSingleBatch) {
  Vip vip(1);
  UpdateReal ureal{};
  ureal.action = ModifyAction::ADD;
  std::vector<UpdateReal> adds;
  for (int i = 0; i < 3; i++) {
    ureal.updatedReal.num = i;
    ureal.updatedReal.weight = 1;
    ureal.updatedReal.hash = i;
    adds.push_back(ureal);
  }
  vip.batchRealsUpdate(adds);

  UpdateReal addNew{}, delOld{};
  addNew.action = ModifyAction::ADD;
  addNew.updatedReal.num = 3;
  addNew.updatedReal.weight = 1;
  addNew.updatedReal.hash = 3;
  delOld.action = ModifyAction::DEL;
  delOld.updatedReal.num = 1;

  std::vector<UpdateReal> mixed = {addNew, delOld};
  auto delta = vip.batchRealsUpdate(mixed);
  EXPECT_GT(delta.size(), 0u);

  auto reals = vip.getReals();
  EXPECT_EQ(reals.size(), 3u);
  EXPECT_EQ(std::count(reals.begin(), reals.end(), 1u), 0);
  EXPECT_EQ(std::count(reals.begin(), reals.end(), 3u), 1);
}

TEST(VipTest, ConstructorWithFlagsAndCustomRingSize) {
  const uint32_t ringSize = 97;
  Vip vip(42, 0b1010u, ringSize);
  EXPECT_EQ(vip.getVipNum(), 42u);
  EXPECT_EQ(vip.getVipFlags(), 0b1010u);
  EXPECT_EQ(vip.getChRingSize(), ringSize);
}

} // namespace katran
