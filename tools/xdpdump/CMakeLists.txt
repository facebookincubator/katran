cmake_minimum_required(VERSION 3.9)
project(xdpdump)

find_library(LIBBCC bcc)
# Newer bcc headers include LLVM's, which distros keep off the default include
# path.
find_package(LLVM CONFIG QUIET)

add_library(xdp_event_logger
  XdpEventLogger.h
  XdpEventReader.h
  XdpEventReader.cpp
  XdpEventLogger.cpp
)

target_link_libraries(xdp_event_logger
  katranlb
  pcapwriter
  "Folly::folly"
  "glog::glog"
)

add_library(lxdpdump
  XdpDump.h
  XdpDump.cpp
  XdpDumpKern.h
)
if(LLVM_FOUND)
  target_include_directories(lxdpdump PRIVATE ${LLVM_INCLUDE_DIRS})
endif()

target_link_libraries(lxdpdump
  xdp_event_logger
  "${LIBELF}"
  "${LIBZ}"
  "${LIBBCC}"
  "Folly::folly"
  "glog::glog"
)

add_executable(xdpdump xdpdump_tool.cpp)
target_link_libraries(xdpdump
  iphelpers
  lxdpdump
  Folly::folly
  glog::glog
  ${LIBGFLAGS_LIBRARY}
)
