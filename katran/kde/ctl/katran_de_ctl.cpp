#include <signal.h>
#include <functional>

#include <CLI/CLI.hpp>
#include <folly/IPAddress.h>
#include <folly/init/Init.h>
#include <folly/io/async/AsyncSignalHandler.h>
#include <folly/io/async/EventBase.h>
#include <glog/logging.h>
#include <thrift/lib/cpp2/util/ScopedServerThread.h>

#include "katran/kde/api/DirectEncapClientApi.h"
#include "katran/kde/core/ClientDirectEncap.h"
#include "katran/kde/core/KdeStatsOtel.h"
#include "katran/kde/ctl/CliParser.h"
#include "katran/kde/ctl/KatranDeThrift.h"
#include "katran/kde/ctl/KdePinger.h"
#include "katran/kde/ctl/Utils.h"

using namespace katran_de::ctl;

namespace {

void install(const InstallArgs& installArgs) {
  katran_de::KdeInstallParams apiArgs{
      .detach = installArgs.detach,
      .cgroupPath = installArgs.cgroup,
      .iface = installArgs.iface,
      .clientZone = installArgs.clientZone,
      .pin = installArgs.pin,
      .kdePort = installArgs.kdePort,
      .hostMode = installArgs.hostMode,
      .natMode = installArgs.natMode,
  };
  if (installArgs.otel && !installArgs.detach) {
    apiArgs.otelStats = katran_tpr::KdeOtelOptions{};
  }
  if (!katran_de::DirectEncapClientApi::installWithParams(apiArgs)) {
    LOG(ERROR) << "Failed to install Katran DirectEncap";
    exit(1);
  }
  if (installArgs.detach) {
    LOG(INFO) << "Katran DirectEncap client install done, exiting.";
    exit(0);
  }

  apache::thrift::util::ScopedServerThread thriftThread;
  if (!startCounterExport(installArgs.thriftPort, thriftThread)) {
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
      /*zones=*/oss_kde_zones);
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

void clean(const CleanArgs& cleanArgs) {
  if (katran_tpr::ClientDirectEncap::clean(cleanArgs.cgroup, cleanArgs.iface, 0)
          .hasError()) {
    exit(1);
  }
}

void stats(const StatsArgs& statsArgs, bool statusCheck) {
  exit(reportStats(statsArgs, statusCheck, oss_kde_zones));
}

void ping(const PingArgs& pingArgs) {
  KdePinger pinger(pingArgs.threadCount);
  pinger.ping(
      folly::IPAddress(pingArgs.ipAddress), pingArgs.port, pingArgs.count);
}

} // namespace

int main(int argc, char* argv[]) {
  auto options = folly::InitOptions().removeFlags(false).useGFlags(false);
  folly::Init init(&argc, &argv, options);

  auto cli = CliParser::genCliApp(
      install, clean, stats, DirectEncapMode::CLIENT, ping);
  CLI11_PARSE(*cli, argc, argv);
  return 0;
}
