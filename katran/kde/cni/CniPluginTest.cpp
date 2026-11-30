#include <filesystem>
#include <stdexcept>

#include <folly/json/json.h>
#include <folly/portability/GTest.h>
#include <folly/testing/TestUtil.h>

#include "katran/kde/cni/CniPlugin.h"

namespace katran_de::cni {
namespace {

TEST(CniPluginTest, ConfigDefaults) {
  auto cfg = parseConfig(folly::parseJson(R"({"cniVersion": "1.0.0"})"));
  EXPECT_EQ(cfg.cniVersion, "1.0.0");
  EXPECT_EQ(cfg.zone, "");
  EXPECT_FALSE(cfg.natMode);
  EXPECT_FALSE(cfg.kdePort);
  EXPECT_EQ(cfg.pinRoot, "/sys/fs/bpf/katran-kde");
  EXPECT_EQ(cfg.cgroupRoot, "/sys/fs/cgroup/kubepods.slice");
  EXPECT_TRUE(cfg.prevResult.isNull());
}

TEST(CniPluginTest, ConfigFields) {
  auto cfg = parseConfig(folly::parseJson(R"({
    "cniVersion": "1.0.0",
    "zone": "zone_4",
    "natMode": true,
    "kdePort": true,
    "pinRoot": "/sys/fs/bpf/test",
    "cgroupRoot": "/sys/fs/cgroup/test",
    "prevResult": {"interfaces": [{"name": "eth0"}]}
  })"));
  EXPECT_EQ(cfg.zone, "zone_4");
  EXPECT_TRUE(cfg.natMode);
  EXPECT_TRUE(cfg.kdePort);
  EXPECT_EQ(cfg.pinRoot, "/sys/fs/bpf/test");
  EXPECT_EQ(cfg.cgroupRoot, "/sys/fs/cgroup/test");
  EXPECT_EQ(cfg.prevResult["interfaces"][0]["name"], "eth0");
}

TEST(CniPluginTest, ConfigRejectsInvalid) {
  EXPECT_THROW(parseConfig(folly::parseJson("{}")), std::invalid_argument);
  EXPECT_THROW(
      parseConfig(folly::parseJson(R"({"cniVersion": "1.0.0", "zone": "x"})")),
      std::invalid_argument);
  // a client is in exactly one zone
  EXPECT_THROW(
      parseConfig(
          folly::parseJson(
              R"({"cniVersion": "1.0.0", "zone": "zone_1,zone_2"})")),
      std::invalid_argument);
  EXPECT_THROW(
      parseConfig(
          folly::parseJson(R"({"cniVersion": "1.0.0", "natMode": "yes"})")),
      std::invalid_argument);
}

TEST(CniPluginTest, CniArgs) {
  auto args = parseCniArgs(
      "IgnoreUnknown=1;K8S_POD_NAMESPACE=ns;K8S_POD_UID=1234-abcd");
  EXPECT_EQ(args["K8S_POD_UID"], "1234-abcd");
  EXPECT_EQ(args["K8S_POD_NAMESPACE"], "ns");
  EXPECT_TRUE(parseCniArgs("").empty());
}

TEST(CniPluginTest, FindPodCgroupSystemd) {
  folly::test::TemporaryDirectory root;
  auto qos = root.path() / "kubepods-besteffort.slice";
  auto pod = qos / "kubepods-besteffort-pod1234_abcd.slice";
  std::filesystem::create_directories(pod / "cri-containerd-x.scope");
  std::filesystem::create_directories(
      qos / "kubepods-besteffort-pod9999_abcd.slice");
  EXPECT_EQ(findPodCgroup(root.path().string(), "1234-abcd"), pod.string());
}

TEST(CniPluginTest, FindPodCgroupGuaranteed) {
  folly::test::TemporaryDirectory root;
  auto pod = root.path() / "kubepods-pod1234_abcd.slice";
  std::filesystem::create_directories(pod);
  EXPECT_EQ(findPodCgroup(root.path().string(), "1234-abcd"), pod.string());
}

TEST(CniPluginTest, FindPodCgroupCgroupfs) {
  folly::test::TemporaryDirectory root;
  auto pod = root.path() / "burstable" / "pod1234-abcd";
  std::filesystem::create_directories(pod);
  EXPECT_EQ(findPodCgroup(root.path().string(), "1234-abcd"), pod.string());
}

TEST(CniPluginTest, FindPodCgroupMissing) {
  folly::test::TemporaryDirectory root;
  // too deep: pods sit at most one QoS level below the root
  std::filesystem::create_directories(
      root.path() / "a" / "b" / "kubepods-pod1234_abcd.slice");
  EXPECT_EQ(findPodCgroup(root.path().string(), "1234-abcd"), std::nullopt);
  EXPECT_EQ(findPodCgroup("/nonexistent", "1234-abcd"), std::nullopt);
}

TEST(CniPluginTest, ErrorResult) {
  auto err = errorResult("1.0.0", kCniErrInvalidConfig, "bad");
  EXPECT_EQ(err["cniVersion"], "1.0.0");
  EXPECT_EQ(err["code"], 7);
  EXPECT_EQ(err["msg"], "bad");
}

} // namespace
} // namespace katran_de::cni
