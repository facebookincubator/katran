#pragma once

#include <folly/io/async/AsyncSignalHandler.h>
#include <folly/io/async/EventBase.h>
#include <glog/logging.h>
#include <signal.h>
#include <thrift/lib/cpp2/util/ScopedServerThread.h>
#include <cstdlib>
#include <functional>
#include <memory>
#include "katran/kde/api/DirectEncapClientApi.h"
#include "katran/kde/consts.h"
#include "katran/kde/core/KdeStatsOtel.h"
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
  katran_de::KdeInstallParams params{
      .detach = installArgs.detach,
      .cgroupPath = installArgs.cgroup,
      .iface = installArgs.iface,
      .clientZone = installArgs.clientZone,
      .pin = installArgs.pin,
      .kdePort = installArgs.kdePort,
      .hostMode = installArgs.hostMode,
      .natMode = installArgs.natMode,
      .zone_map = opts.zones,
  };
  if (installArgs.otel && !installArgs.detach) {
    params.otelStats = (opts.makeOtelOptions) ? opts.makeOtelOptions()
                                              : katran_tpr::KdeOtelOptions{};
  }
  if (installArgs.checkJK && opts.rolloutCheck) {
    params.rolloutCheck = opts.rolloutCheck;
  }
  if (!katran_de::DirectEncapClientApi::installWithParams(params)) {
    LOG(ERROR) << "Failed to install Katran DirectEncap";
    exit(1);
  }
  if (installArgs.detach) {
    LOG(INFO) << "Katran DirectEncap client install done, exiting.";
    exit(0);
  }

  apache::thrift::util::ScopedServerThread thriftThread;
  if (!startCounterExport(
          installArgs.thriftPort,
          thriftThread,
          std::make_shared<KatranDeServiceHandler>(),
          opts.configureThrift)) {
    katran_de::DirectEncapClientApi::uninstall();
    exit(1);
  }

  folly::EventBase evb;
  folly::CallbackAsyncSignalHandler signalHandler{
      &evb, [&](int) noexcept { evb.terminateLoopSoon(); }};
  signalHandler.registerSignalHandler(SIGTERM);
  signalHandler.registerSignalHandler(SIGINT);

  StatsPrinter printer(
      /*details=*/installArgs.details,
      /*json=*/false,
      /*jsonDeltaSec=*/0,
      /*zones=*/opts.zones);
  std::function<void()> printStats = [&]() {
    auto stats = katran_de::DirectEncapClientApi::stats();
    printer.printNewStats(stats.so_stats, stats.tc_stats);
    evb.runAfterDelay(printStats, 1000);
  };
  if (!installArgs.quiet) {
    evb.runAfterDelay(printStats, 1000);
  }

  LOG(INFO)
      << "Katran DirectEncap client is running... <Ctrl+C> to exit with cleanup";

  evb.loopForever();
  thriftThread.stop(); // no-op when --thrift-port not set
  katran_de::DirectEncapClientApi::uninstall();
}

} // namespace katran_de::ctl
