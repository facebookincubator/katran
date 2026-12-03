find_package(Protobuf REQUIRED)
find_package(gRPC CONFIG QUIET)
if(NOT gRPC_FOUND)
  # Ubuntu 22.04's gRPC has pkg-config files but no CMake package.
  pkg_check_modules(GRPCPP REQUIRED IMPORTED_TARGET GLOBAL grpc++)
  find_program(GRPC_CPP_PLUGIN grpc_cpp_plugin REQUIRED)
  add_library(gRPC::grpc++ ALIAS PkgConfig::GRPCPP)
  add_executable(gRPC::grpc_cpp_plugin IMPORTED)
  set_target_properties(gRPC::grpc_cpp_plugin PROPERTIES
    IMPORTED_LOCATION "${GRPC_CPP_PLUGIN}")
endif()

set(proto_dir "${CMAKE_CURRENT_SOURCE_DIR}/protos")
set(generated_dir "${CMAKE_CURRENT_BINARY_DIR}/generated")
set(generated_files
  "${generated_dir}/katran.pb.h"
  "${generated_dir}/katran.pb.cc"
  "${generated_dir}/katran.grpc.pb.h"
  "${generated_dir}/katran.grpc.pb.cc"
)
file(MAKE_DIRECTORY "${generated_dir}")
add_custom_command(
  OUTPUT ${generated_files}
  COMMAND protobuf::protoc
    "--proto_path=${proto_dir}"
    "--cpp_out=${generated_dir}"
    "--grpc_out=${generated_dir}"
    "--plugin=protoc-gen-grpc=$<TARGET_FILE:gRPC::grpc_cpp_plugin>"
    "${proto_dir}/katran.proto"
  DEPENDS "${proto_dir}/katran.proto"
  COMMENT "Generating the gRPC code for katran.proto"
)

add_library(katran_service_handler
  KatranGrpcService.h
  KatranGrpcService.cpp
  ${generated_files}
)
target_include_directories(katran_service_handler PUBLIC "${generated_dir}")
target_link_libraries(katran_service_handler PUBLIC
  katranlb
  mac_helpers
  Folly::folly
  gRPC::grpc++
  protobuf::libprotobuf
)

add_library(grpc_signal_handler
  GrpcSignalHandler.cpp
  GrpcSignalHandler.h
)
target_link_libraries(grpc_signal_handler PUBLIC Folly::folly gRPC::grpc++)

add_executable(katran_server_grpc katran_server.cpp)
target_link_libraries(katran_server_grpc
  katran_service_handler
  grpc_signal_handler
  glog::glog
  ${LIBGFLAGS_LIBRARY}
)

install(TARGETS katran_server_grpc
  DESTINATION example
)
