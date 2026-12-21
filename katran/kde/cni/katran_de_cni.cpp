// Chained CNI plugin: attaches the KDE client to each pod when it is created
// and removes it when the pod is deleted. Runs after the cluster's main CNI,
// which has already set up the pod's interface.

#include <fcntl.h>
#include <sched.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <iterator>
#include <string>

#include <folly/Expected.h>
#include <folly/init/Init.h>
#include <folly/json/json.h>
#include <glog/logging.h>

#include "katran/kde/cni/CniPlugin.h"
#include "katran/kde/core/ClientDirectEncap.h"

using namespace katran_de::cni;

namespace {

std::string env(const char* name) {
  const char* value = std::getenv(name);
  return value ? value : "";
}

void print(const folly::dynamic& result) {
  std::cout << folly::toPrettyJson(result) << std::endl;
}

int fail(const std::string& cniVersion, int code, const std::string& msg) {
  print(errorResult(cniVersion, code, msg));
  return 1;
}

std::string pinDir(const Config& cfg, const std::string& podUid) {
  return (std::filesystem::path(cfg.pinRoot) / podUid).string();
}

folly::Expected<folly::Unit, std::string> attach(
    const Config& cfg,
    const std::string& podUid) {
  auto cgroup = findPodCgroup(cfg.cgroupRoot, podUid);
  if (!cgroup) {
    return folly::makeUnexpected(
        "no cgroup for pod " + podUid + " under " + cfg.cgroupRoot);
  }

  const std::string pins = pinDir(cfg, podUid);
  std::error_code ec;
  std::filesystem::create_directories(pins, ec);
  if (ec) {
    return folly::makeUnexpected(
        "failed to create " + pins + ": " + ec.message());
  }
  ::setenv("KATRAN_DE_PIN_PATH", pins.c_str(), 1);

  // TC attaches to the pod's interface, so it must run in the pod's netns.
  // The cgroup and bpffs paths are host paths and work from any netns.
  const std::string netns = env("CNI_NETNS");
  int nsFd = ::open(netns.c_str(), O_RDONLY | O_CLOEXEC);
  if (nsFd < 0) {
    return folly::makeUnexpected("failed to open netns " + netns);
  }
  int rc = ::setns(nsFd, CLONE_NEWNET);
  ::close(nsFd);
  if (rc != 0) {
    return folly::makeUnexpected("failed to enter netns " + netns);
  }

  katran_tpr::ClientDirectEncap client(
      katran_tpr::directEncapParams{
          .iface = env("CNI_IFNAME"),
          .clientZone = katran_tpr::parseZones(cfg.zone, oss_kde_zones),
          .zoneMap = oss_kde_zones,
          .encapPort = cfg.kdePort ? katran_tpr::GuePort::KDE
                                   : katran_tpr::GuePort::DEFAULT,
          .natMode = cfg.natMode,
          .cgroupPath = *cgroup,
          .pin = true,
      });
  auto res = client.init();
  if (res.hasError()) {
    // the client's destructor detaches whatever init attached
    return folly::makeUnexpected(std::string(res.error().what()));
  }
  // keep the programs attached after this process exits
  client.detach();
  LOG(INFO) << "Attached Katran DirectEncap to pod " << podUid << ", cgroup "
            << *cgroup;
  return folly::Unit();
}

// Must succeed when called more than once or after the pod is gone. The TC
// program goes away with the pod's netns, so only SockOps needs a detach.
void detach(const Config& cfg, const std::string& podUid) {
  const std::string pins = pinDir(cfg, podUid);
  ::setenv("KATRAN_DE_PIN_PATH", pins.c_str(), 1);
  if (auto cgroup = findPodCgroup(cfg.cgroupRoot, podUid)) {
    katran_tpr::BaseDirectEncap::cleanSockOps(*cgroup);
  }
  std::error_code ec;
  std::filesystem::remove_all(pins, ec);
  if (ec) {
    LOG(ERROR) << "Failed to remove " << pins << ": " << ec.message();
  }
}

} // namespace

int main(int argc, char* argv[]) {
  // stdout carries the CNI result, so logs must go to stderr
  FLAGS_logtostderr = true;
  auto options = folly::InitOptions().removeFlags(false).useGFlags(false);
  folly::Init init(&argc, &argv, options);

  const std::string command = env("CNI_COMMAND");
  if (command == "VERSION") {
    print(
        folly::dynamic::object("cniVersion", "1.1.0")(
            "supportedVersions",
            folly::dynamic::array(
                "0.3.0", "0.3.1", "0.4.0", "1.0.0", "1.1.0")));
    return 0;
  }

  const std::string input{
      std::istreambuf_iterator<char>(std::cin),
      std::istreambuf_iterator<char>()};
  folly::dynamic conf;
  try {
    conf = folly::parseJson(input);
  } catch (const std::exception& e) {
    return fail("", kCniErrDecode, e.what());
  }
  Config cfg;
  try {
    cfg = parseConfig(conf);
  } catch (const std::invalid_argument& e) {
    auto* version = conf.isObject() ? conf.get_ptr("cniVersion") : nullptr;
    return fail(
        version && version->isString() ? version->asString() : "",
        kCniErrInvalidConfig,
        e.what());
  }

  const std::string podUid = parseCniArgs(env("CNI_ARGS"))["K8S_POD_UID"];

  if (command == "ADD") {
    if (cfg.prevResult.isNull()) {
      return fail(
          cfg.cniVersion,
          kCniErrInvalidConfig,
          "katran-kde must be chained after the main CNI plugin");
    }
    // KDE is an optional fast path: connections that don't negotiate it use
    // the load balancer. A failed attach logs and lets the pod start.
    if (podUid.empty()) {
      LOG(ERROR) << "No K8S_POD_UID in CNI_ARGS, skipping Katran DirectEncap";
    } else if (auto res = attach(cfg, podUid); res.hasError()) {
      LOG(ERROR) << "Failed to attach Katran DirectEncap to pod " << podUid
                 << ": " << res.error();
      detach(cfg, podUid);
    }
    folly::dynamic result = cfg.prevResult;
    result["cniVersion"] = cfg.cniVersion;
    print(result);
    return 0;
  }
  if (command == "DEL") {
    if (!podUid.empty()) {
      detach(cfg, podUid);
    }
    return 0;
  }
  if (command == "CHECK" || command == "STATUS" || command == "GC") {
    return 0;
  }
  return fail(
      cfg.cniVersion, kCniErrInvalidEnv, "unknown CNI_COMMAND: " + command);
}
