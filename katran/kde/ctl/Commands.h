#pragma once

#include <folly/io/async/AsyncSignalHandler.h>
#include <folly/io/async/EventBase.h>
#include <glog/logging.h>
#include <signal.h>
#include <thrift/lib/cpp2/util/ScopedServerThread.h>
#include <cstdlib>
#include <functional>
#include <memory>
#include "fb303/ServiceData.h"
#include "katran/kde/consts.h"
#include "katran/kde/core/ClientDirectEncap.h"
#include "katran/kde/core/KdeStatsOtel.h"
#include "katran/kde/core/KdeStatsPoller.h"
#include "katran/kde/ctl/CliParser.h"
#include "katran/kde/ctl/KatranDeThrift.h"
#include "katran/kde/ctl/Utils.h"

namespace katran_de::ctl {

struct InstallOpts {
  decltype(oss_kde_zones)& zones{oss_kde_zones};
  std::function<void(apache::thrift::ThriftServer&)> configureThrift;
  std::function<katran_tpr::KdeOtelOptions()> makeOtelOptions;
  std::function<bool()> rolloutCheck;
};

inline void runInstall(
    const InstallArgs& installArgs,
    const InstallOpts& opts) {
  bool enabled = true;
  if (installArgs.checkJK && opts.rolloutCheck &&
      !rolloutEnabled(opts.rolloutCheck, false)) {
    enabled = false;
    LOG(INFO) << "Katran DirectEncap Client disabled by rollout check";
  }

  apache::thrift::util::ScopedServerThread thriftThread;
  if (!startCounterExport(
          installArgs.thriftPort,
          thriftThread,
          std::make_shared<KatranDeServiceHandler>(),
          opts.configureThrift)) {
    exit(1);
  }

  folly::EventBase evb;
  folly::CallbackAsyncSignalHandler signalHandler{
      &evb, [&](int) noexcept { evb.terminateLoopSoon(); }};
  signalHandler.registerSignalHandler(SIGTERM);
  signalHandler.registerSignalHandler(SIGINT);
  facebook::fb303::fbData->setCounter(
      "katran_de.client.enabled", enabled ? 1 : 0);

  if (!enabled) {
    // Stay up serving counters with no BPF attached, as the API version did.
    if (!installArgs.detach) {
      evb.loopForever();
      thriftThread.stop();
    }
    return;
  }
  katran_tpr::directEncapParams params{
      .iface = installArgs.iface,
      .clientZone = katran_tpr::parseZones(installArgs.clientZone, opts.zones),
      .zoneMap = opts.zones,
      .set_limits = false,
      .encapPort = installArgs.kdePort ? katran_tpr::GuePort::KDE
                                       : katran_tpr::GuePort::DEFAULT,
      .hostMode = installArgs.hostMode,
      .natMode = installArgs.natMode,
      .cgroupPath = installArgs.cgroup,
      .pin = installArgs.pin,
      .clearSkbMark = installArgs.clearSkbMark,
  };
  auto client = std::make_unique<katran_tpr::ClientDirectEncap>(params);
  if (auto res = client->init(); res.hasError()) {
    LOG(FATAL) << "Katran DirectEncap Client failed to initialize, ERR: "
               << res.error().what();
  }
  if (installArgs.detach) {
    LOG(INFO) << "Katran DirectEncap client install done, exiting.";
    client->detach();
    exit(0);
  }
  facebook::fb303::fbData->setCounter("katran_de.client.running", 1);

  std::unique_ptr<katran_tpr::KdeStatsPoller> kdeStatsPoller;
  std::unique_ptr<katran_tpr::KdeStatsOtel> kdeStatsOtel;

  if (installArgs.otel) {
    katran_tpr::KdeStatsOtel::initGlobal(
        (opts.makeOtelOptions) ? opts.makeOtelOptions()
                               : katran_tpr::KdeOtelOptions{});
    kdeStatsOtel =
        std::make_unique<katran_tpr::KdeStatsOtel>(client.get(), &evb);
    auto res = kdeStatsOtel->runStatsPoller();
    if (res.hasError()) {
      LOG(ERROR) << "Error initializing OTEL stats poller: "
                 << res.error().what();
    }
  } else {
    kdeStatsPoller = std::make_unique<katran_tpr::KdeStatsPoller>(
        client.get(), &evb, "katran_de");
    auto res = kdeStatsPoller->runStatsPoller();
    if (res.hasError()) {
      LOG(ERROR) << "Error initializing fb303 stats poller: "
                 << res.error().what();
    }
  }

  /* arm stats printer, killswitch on evb */
  StatsPrinter printer(
      /*details=*/installArgs.details,
      /*json=*/false,
      /*jsonDeltaSec=*/0,
      /*zones=*/opts.zones);
  std::function<void()> printStats = [&]() {
    if (client) {
      printer.printNewStats(client->getSoStats(), client->getTcStats());
    }
    evb.runAfterDelay(printStats, 1000);
  };
  if (!installArgs.quiet) {
    evb.runAfterDelay(printStats, 1000);
  }

  std::function<void()> uninstall = [&]() {
    if (!client) {
      return;
    }
    kdeStatsPoller.reset();
    kdeStatsOtel.reset();
    katran_tpr::KdeStatsOtel::shutdownGlobal();
    client.reset();
    LOG(INFO) << "Katran DirectEncap Client shutdown";
    facebook::fb303::fbData->setCounter("katran_de.client.running", 0);
  };

  /* arm the kill switch */
  std::function<void()> checkKillSwitch = [&]() {
    if (rolloutEnabled(opts.rolloutCheck, /*valueOnError=*/true)) {
      evb.runAfterDelay(checkKillSwitch, 60 * 1000);
      return;
    } else {
      LOG(INFO) << "Client killswitch disabled the feature, uninstalling...";
      uninstall();
      facebook::fb303::fbData->setCounter("katran_de.client.enabled", 0);
    }
  };
  if (installArgs.checkJK && opts.rolloutCheck) {
    evb.runAfterDelay(checkKillSwitch, 60 * 1000);
  }

  LOG(INFO)
      << "Katran DirectEncap client is running... <Ctrl+C> to exit with cleanup";

  evb.loopForever();
  thriftThread.stop(); // no-op when --thrift-port not set
  uninstall();
}

} // namespace katran_de::ctl
