#pragma once

#include <map>
#include <optional>
#include <string>

#include <folly/json/dynamic.h>

namespace katran_de::cni {

// CNI error codes from the spec that the plugin returns.
constexpr int kCniErrInvalidEnv = 4;
constexpr int kCniErrDecode = 6;
constexpr int kCniErrInvalidConfig = 7;

// Plugin settings, read from the plugin's entry in the network config list.
struct Config {
  std::string cniVersion;
  std::string zone;
  bool natMode{false};
  bool kdePort{false};
  // Per-pod pins go to <pinRoot>/<pod UID>.
  std::string pinRoot{"/sys/fs/bpf/katran-kde"};
  std::string cgroupRoot{"/sys/fs/cgroup/kubepods.slice"};
  // Result of the previous plugin in the chain, printed unchanged on ADD.
  folly::dynamic prevResult{nullptr};
};

// Throws std::invalid_argument on a missing or invalid field.
Config parseConfig(const folly::dynamic& conf);

// CNI_ARGS is "K1=V1;K2=V2"; kubelet passes K8S_POD_UID there.
std::map<std::string, std::string> parseCniArgs(const std::string& args);

// Finds the pod's cgroup v2 directory within two levels of cgroupRoot, for
// either kubelet cgroup driver: systemd names it
// kubepods-<qos>-pod<uid with '_' for '-'>.slice, cgroupfs names it pod<uid>.
std::optional<std::string> findPodCgroup(
    const std::string& cgroupRoot,
    const std::string& podUid);

folly::dynamic
errorResult(const std::string& cniVersion, int code, const std::string& msg);

} // namespace katran_de::cni
