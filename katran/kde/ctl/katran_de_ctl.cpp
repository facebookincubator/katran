#include <CLI/CLI.hpp>
#include <folly/IPAddress.h>
#include <folly/init/Init.h>

#include "katran/kde/core/ClientDirectEncap.h"
#include "katran/kde/ctl/CliParser.h"
#include "katran/kde/ctl/Commands.h"
#include "katran/kde/ctl/KdePinger.h"
#include "katran/kde/ctl/Utils.h"

using namespace katran_de::ctl;

namespace {

void install(const InstallArgs& installArgs) {
  katran_de::ctl::runInstall(installArgs, {});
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
