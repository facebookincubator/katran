katran_add_test(TARGET iphelpers-tests
  SOURCES
  IpHelpersTest.cpp
  DEPENDS
  iphelpers
)

katran_add_test(TARGET chhelpers-tests
  SOURCES
  CHHelpersTest.cpp
  DEPENDS
  katranlb
)

katran_add_test(TARGET libkatran-tests
  SOURCES
  KatranLbTest.cpp
  DEPENDS
  katranlb
)

katran_add_test(TARGET vip-tests
  SOURCES
  VipTest.cpp
  DEPENDS
  katranlb
)

katran_add_test(TARGET eventpipe-callback-test
  SOURCES
  EventPipeCallbackTest.cpp
  DEPENDS
  katranlb
)

katran_add_test(TARGET monitoring-service-core-test
  SOURCES
  MonitoringServiceCoreTest.cpp
  DEPENDS
  katranlb
)

katran_add_test(TARGET pcap-writer-test
  SOURCES
  PcapWriterTest.cpp
  DEPENDS
  katranlb
)

katran_add_test(TARGET machelpers-tests
  SOURCES
  MacHelpersTest.cpp
  DEPENDS
  mac_helpers
)

katran_add_test(TARGET netlink-tests
  SOURCES
  NetlinkTest.cpp
  DEPENDS
  bpfadapter
)

katran_add_test(TARGET pipewriter-tests
  SOURCES
  PipeWriterTest.cpp
  DEPENDS
  pcapwriter
)

katran_add_test(TARGET murmurhash3-test
  SOURCES
  MurmurHash3Test.cpp
  DEPENDS
  murmur3
)

katran_add_test(TARGET datawriter-tests
  SOURCES
  DataWriterTest.cpp
  DEPENDS
  pcapwriter
)

katran_add_test(TARGET pcapmsg-tests
  SOURCES
  PcapMsgTest.cpp
  DEPENDS
  pcapwriter
)

katran_add_test(TARGET katransimulatorutils-tests
  SOURCES
  KatranSimulatorUtilsTest.cpp
  DEPENDS
  katransimulator
)

katran_add_test(TARGET maglevbase-tests
  SOURCES
  MaglevBaseTest.cpp
  DEPENDS
  chhelpers
)

katran_add_test(TARGET monitoringstructs-tests
  SOURCES
  MonitoringStructsTest.cpp
  DEPENDS
  pcapwriter
)

katran_add_test(TARGET maglevhash-tests
  SOURCES
  MaglevHashTest.cpp
  DEPENDS
  chhelpers
)

katran_add_test(TARGET katran-event-reader-tests
  SOURCES
  KatranEventReaderTest.cpp
  DEPENDS
  katranlb
)

# Runs real packets through balancer_test.bpf.o with BPF_PROG_TEST_RUN, so it
# needs root and the bpf label like the other tests that load a program.
add_executable(lru-index-reuse-tests
  KatranLruIndexReuseTest.cpp
  "${KATRAN_FBCODE_ROOT}/katran/lib/tests/common/TestMain.cpp"
)
target_link_libraries(lru-index-reuse-tests PRIVATE
  katranlb
  bpfadapter
  ${LIBGMOCK_LIBRARIES}
  Folly::folly
)
target_include_directories(lru-index-reuse-tests PRIVATE
  ${KATRAN_INCLUDE_DIR}
  ${LIBGMOCK_INCLUDE_DIR}
)
target_compile_definitions(lru-index-reuse-tests PRIVATE
  ${LIBGMOCK_DEFINES}
  KATRAN_BPF_DIR="${KATRAN_BPF_DIR}"
)
add_dependencies(lru-index-reuse-tests bpf_balancer_test)
gtest_discover_tests(lru-index-reuse-tests
  DISCOVERY_MODE PRE_TEST
  PROPERTIES TIMEOUT 120 LABELS bpf
)
