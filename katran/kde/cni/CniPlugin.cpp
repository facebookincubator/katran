#include "katran/kde/cni/CniPlugin.h"

#include <algorithm>
#include <filesystem>
#include <stdexcept>
#include <system_error>
#include <vector>

#include <folly/String.h>

#include "katran/kde/consts.h"

namespace katran_de::cni {

namespace {

std::string getString(
    const folly::dynamic& conf,
    const char* key,
    const std::string& fallback) {
  auto* v = conf.get_ptr(key);
  if (!v) {
    return fallback;
  }
  if (!v->isString()) {
    throw std::invalid_argument(std::string(key) + " must be a string");
  }
  return v->asString();
}

bool getBool(const folly::dynamic& conf, const char* key) {
  auto* v = conf.get_ptr(key);
  if (!v) {
    return false;
  }
  if (!v->isBool()) {
    throw std::invalid_argument(std::string(key) + " must be a boolean");
  }
  return v->asBool();
}

} // namespace

Config parseConfig(const folly::dynamic& conf) {
  if (!conf.isObject()) {
    throw std::invalid_argument("network config must be a JSON object");
  }
  Config cfg;
  cfg.cniVersion = getString(conf, "cniVersion", "");
  if (cfg.cniVersion.empty()) {
    throw std::invalid_argument("cniVersion is required");
  }
  cfg.zone = getString(conf, "zone", "");
  cfg.natMode = getBool(conf, "natMode");
  cfg.kdePort = getBool(conf, "kdePort");
  cfg.pinRoot = getString(conf, "pinRoot", cfg.pinRoot);
  cfg.cgroupRoot = getString(conf, "cgroupRoot", cfg.cgroupRoot);
  if (auto* prev = conf.get_ptr("prevResult")) {
    cfg.prevResult = *prev;
  }

  // a client is in exactly one zone; an empty zone means the default zone
  bool knownZone = cfg.zone.empty() || cfg.zone == "none";
  for (const auto& zone : oss_kde_zones) {
    knownZone = knownZone || cfg.zone == zone.zone_name;
  }
  if (!knownZone) {
    throw std::invalid_argument("invalid zone: " + cfg.zone);
  }
  return cfg;
}

std::map<std::string, std::string> parseCniArgs(const std::string& args) {
  std::map<std::string, std::string> result;
  std::vector<std::string> pairs;
  folly::split(';', args, pairs, /*ignoreEmpty=*/true);
  for (const auto& pair : pairs) {
    std::string key;
    std::string value;
    if (folly::split('=', pair, key, value)) {
      result[key] = value;
    }
  }
  return result;
}

std::optional<std::string> findPodCgroup(
    const std::string& cgroupRoot,
    const std::string& podUid) {
  std::string systemdUid = podUid;
  std::replace(systemdUid.begin(), systemdUid.end(), '-', '_');
  const std::string systemdSuffix = "pod" + systemdUid + ".slice";
  const std::string cgroupfsName = "pod" + podUid;

  std::error_code ec;
  std::filesystem::recursive_directory_iterator it(cgroupRoot, ec);
  for (; !ec && it != std::filesystem::recursive_directory_iterator();
       it.increment(ec)) {
    if (!it->is_directory(ec)) {
      continue;
    }
    // pods sit directly under the root (guaranteed QoS) or one QoS level down
    if (it.depth() >= 1) {
      it.disable_recursion_pending();
    }
    const std::string name = it->path().filename().string();
    if (name == cgroupfsName ||
        (name.size() >= systemdSuffix.size() &&
         name.compare(
             name.size() - systemdSuffix.size(),
             systemdSuffix.size(),
             systemdSuffix) == 0)) {
      return it->path().string();
    }
  }
  return std::nullopt;
}

folly::dynamic
errorResult(const std::string& cniVersion, int code, const std::string& msg) {
  return folly::dynamic::object("cniVersion", cniVersion)("code", code)(
      "msg", msg);
}

} // namespace katran_de::cni
