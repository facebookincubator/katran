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

#include "katran/kde/api/DirectEncapApiBase.h"

#include <atomic>
#include <chrono>
#include <memory>
#include <thread>

#include <folly/synchronization/Baton.h>
#include <gtest/gtest.h>

namespace katran_de {

namespace {

// The production killswitch check, with the 60 s delay turned down to 0 so a
// check is always in flight: it re-arms itself on evbThread_ holding a raw
// `this`, reads rolloutCheck_ and calls a virtual that is pure in the base.
class RearmingApi : public DirectEncapApiBase {
 public:
  ~RearmingApi() override {
    stopKillswitchChecks();
  }

  void armCheck() {
    rolloutCheck_ = []() { return true; };
    checkKillswitch();
  }

  folly::Baton<>& firstCheck() {
    return firstCheck_;
  }

  int checks() const {
    return checks_.load();
  }

 protected:
  bool initImpl(const KdeInstallParams& /*params*/) override {
    return true;
  }

  void uninstallImpl() override {
    *derivedState_ += 1;
  }

  void checkKillswitch() override {
    auto* evb = evbThread_.getEventBase();
    evb->runImmediatelyOrRunInEventBaseThread([this, evb, stopped = stopped_] {
      evb->runAfterDelay(
          [this, stopped] {
            if (*stopped) {
              return;
            }
            if (checks_.fetch_add(1) == 0) {
              firstCheck_.post();
            }
            if (rolloutEnabled(rolloutCheck_, /*valueOnError=*/true)) {
              checkKillswitch();
            } else {
              uninstallImpl();
            }
          },
          0);
    });
  }

  katran_tpr::BaseDirectEncap* getImpl() override {
    return nullptr;
  }

 private:
  std::unique_ptr<int> derivedState_{std::make_unique<int>(0)};
  std::atomic<int> checks_{0};
  folly::Baton<> firstCheck_;
};

// Arms nothing, so only the base's contract check can fail here.
class UnguardedApi : public DirectEncapApiBase {
 protected:
  bool initImpl(const KdeInstallParams& /*params*/) override {
    return true;
  }
  void uninstallImpl() override {}
  void checkKillswitch() override {}
  katran_tpr::BaseDirectEncap* getImpl() override {
    return nullptr;
  }
};

// The uninstall arm of the production check, with its dispatch taken out of
// the way: the check reaches derived state directly, so what a teardown race
// does to that state is what fails rather than the pure-virtual dispatch. The
// check blocks on a gate the test owns, so one is running while the
// destructor runs.
class UninstallingApi : public DirectEncapApiBase {
 public:
  struct Gate {
    folly::Baton<> inCheck;
    folly::Baton<> release;
  };

  explicit UninstallingApi(std::shared_ptr<Gate> gate)
      : gate_(std::move(gate)) {}

  ~UninstallingApi() override {
    stopKillswitchChecks();
  }

  void armCheck() {
    checkKillswitch();
  }

 protected:
  bool initImpl(const KdeInstallParams& /*params*/) override {
    return true;
  }

  void uninstallImpl() override {
    *derivedState_ += 1;
  }

  void checkKillswitch() override {
    auto* evb = evbThread_.getEventBase();
    evb->runImmediatelyOrRunInEventBaseThread(
        [this, evb, stopped = stopped_, gate = gate_] {
          evb->runAfterDelay(
              [this, stopped, gate] {
                if (*stopped) {
                  return;
                }
                if (checks_.fetch_add(1) == 0) {
                  gate->inCheck.post();
                }
                gate->release.wait();
                UninstallingApi::uninstallImpl();
                UninstallingApi::checkKillswitch();
              },
              0);
        });
  }

  katran_tpr::BaseDirectEncap* getImpl() override {
    return nullptr;
  }

 private:
  std::shared_ptr<Gate> gate_;
  std::unique_ptr<int> derivedState_{std::make_unique<int>(0)};
  std::atomic<int> checks_{0};
};

} // namespace

TEST(DirectEncapApiBaseLifetimeTest, DestroyWithPendingKillswitchCheck) {
  auto api = std::make_unique<RearmingApi>();
  api->armCheck();
  ASSERT_TRUE(api->firstCheck().try_wait_for(std::chrono::seconds(10)));
  ASSERT_GT(api->checks(), 0);

  api.reset();
}

// A check already running when the destructor starts must finish before any
// state it reaches is destroyed.
TEST(DirectEncapApiBaseLifetimeTest, DestroyWhileACheckIsRunning) {
  auto gate = std::make_shared<UninstallingApi::Gate>();
  auto api = std::make_unique<UninstallingApi>(gate);
  api->armCheck();
  ASSERT_TRUE(gate->inCheck.try_wait_for(std::chrono::seconds(10)));

  std::thread destroy([&api] { api.reset(); });
  // Long enough for a destructor that does not wait to free the state the
  // running check is about to reach. Waiting for the absence of that, so a
  // baton or a future has nothing to wait on; it can only let a broken
  // destructor pass, never fail a correct one.
  // NOLINTNEXTLINE(facebook-hte-BadCall-sleep_for)
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  gate->release.post();
  destroy.join();
}

TEST(DirectEncapApiBaseLifetimeTest, MissingStopCallIsFatalInDebug) {
  GTEST_FLAG_SET(death_test_style, "threadsafe");
  EXPECT_DEBUG_DEATH(
      { UnguardedApi api; }, "did not call stopKillswitchChecks");
}

} // namespace katran_de
