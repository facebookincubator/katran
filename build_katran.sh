#!/usr/bin/env bash

 # Copyright (C) 2018-present, Facebook, Inc.
 #
 # This program is free software; you can redistribute it and/or modify
 # it under the terms of the GNU General Public License as published by
 # the Free Software Foundation; version 2 of the License.
 #
 # This program is distributed in the hope that it will be useful,
 # but WITHOUT ANY WARRANTY; without even the implied warranty of
 # MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 # GNU General Public License for more details.
 #
 # You should have received a copy of the GNU General Public License along
 # with this program; if not, write to the Free Software Foundation, Inc.,
 # 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA.

# Installs katran's dependencies and runs the CMake build from README.md, with
# the options and output paths this script had when it built every dependency
# from source.

set -xeo pipefail
NCPUS=$(nproc)
# default to 4 threads for a reasonable build speed (e.g in travis)
if (( NCPUS < 4 )); then
  NCPUS=4
fi
ROOT_DIR=$(pwd)

# Useful constants
COLOR_RED="\033[0;31m"
COLOR_GREEN="\033[0;32m"
COLOR_OFF="\033[0m"

echo -e "${COLOR_RED}[ WARNING ] build_katran.sh is deprecated, see README.md for the CMake build ${COLOR_OFF}"

usage() {
cat 1>&2 <<EOF

Usage ${0##*/} [-h|?] [-p PATH] [-i INSTALL_DIR]
  -p BUILD_DIR                       (optional): Path to the base dir for katran
  -i INSTALL_DIR                     (optional): Prefix of installed dependencies
  -v                                 (optional): make it verbose (even more)
  -h|?                                           Show this help message
EOF
}

while getopts ":hp:i:v" arg; do
  case $arg in
    p)
      BUILD_DIR="${OPTARG}"
      ;;
    i)
      INSTALL_DIR="${OPTARG}"
      ;;
    v)
      VERBOSE=1
      ;;
    h | *) # Display help.
      usage
      exit 0
      ;;
  esac
done

if [ -z "${BUILD_DIR-}" ] ; then
  echo -e "${COLOR_RED}[ INFO ] Build dir is not set. So going to build into _build ${COLOR_OFF}"
  BUILD_DIR=${ROOT_DIR}/_build
fi
if [ -n "$FORCE_INSTALL" ]; then
  rm -rf "$BUILD_DIR"
fi
DEPS_DIR=$BUILD_DIR/deps
KATRAN_BUILD_DIR=$BUILD_DIR/build
mkdir -p "$DEPS_DIR"

CMAKE_FLAGS=(
  -DCMAKE_BUILD_TYPE=RelWithDebInfo
  -DBUILD_TESTS=ON
  # build_bpf_modules_opensource.sh builds the BPF programs, below.
  -DKATRAN_BUILD_BPF=OFF
)
if [ -n "${INSTALL_DIR-}" ]; then
  CMAKE_FLAGS+=(-DCMAKE_PREFIX_PATH="$INSTALL_DIR")
else
  INSTALL_DIR=$DEPS_DIR
fi
if [ "$VERBOSE" = 1 ]; then
  CMAKE_FLAGS+=(-DCMAKE_VERBOSE_MAKEFILE=ON)
fi

on_off() {
  if [ -n "$1" ]; then echo ON; else echo OFF; fi
}
BUILD_EXAMPLE_THRIFT=$(on_off "$BUILD_EXAMPLE_THRIFT$CMAKE_BUILD_EXAMPLE_THRIFT")
BUILD_TOOLS=$(on_off "$BUILD_TOOLS$CMAKE_BUILD_TOOLS")
BUILD_KATRAN_TPR=$(on_off "$BUILD_KATRAN_TPR$CMAKE_BUILD_KATRAN_TPR")
# The gRPC example is built unless BUILD_EXAMPLE_GRPC is set to something other
# than 1.
if [ -z "$BUILD_EXAMPLE_GRPC" ] || [ "$BUILD_EXAMPLE_GRPC" = 1 ] ||
   [ -n "$CMAKE_BUILD_EXAMPLE_GRPC" ]; then
  BUILD_EXAMPLE_GRPC=ON
else
  BUILD_EXAMPLE_GRPC=OFF
fi
CMAKE_FLAGS+=(
  -DKATRAN_BUILD_EXAMPLE_THRIFT="$BUILD_EXAMPLE_THRIFT"
  -DKATRAN_BUILD_EXAMPLE_GRPC="$BUILD_EXAMPLE_GRPC"
  -DKATRAN_BUILD_TOOLS="$BUILD_TOOLS"
  -DKATRAN_BUILD_TPR="$BUILD_KATRAN_TPR"
)

SUDO=sudo
if [ "$(id -u)" -eq 0 ]; then
  SUDO=
fi

get_packages_apt() {
    local pkgs=(build-essential ca-certificates clang cmake curl git
      pkg-config libbpf-dev libelf-dev libmnl-dev zlib1g-dev libzstd-dev
      libgflags-dev)
    if [ "$BUILD_EXAMPLE_THRIFT" = ON ]; then
        pkgs+=(libre2-dev)
    fi
    if [ "$BUILD_EXAMPLE_GRPC" = ON ]; then
        pkgs+=(libgrpc++-dev libprotobuf-dev protobuf-compiler
          protobuf-compiler-grpc)
    fi
    if [ "$BUILD_TOOLS" = ON ]; then
        pkgs+=(libbpfcc-dev llvm-dev)
    fi
    $SUDO apt-get update
    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y "${pkgs[@]}"
}

get_packages_dnf() {
    local pkgs=(gcc-c++ make cmake git pkgconf clang libbpf-devel
      elfutils-libelf-devel libmnl-devel zlib-devel libzstd-devel gflags-devel)
    if [ "$BUILD_EXAMPLE_THRIFT" = ON ]; then
        pkgs+=(re2-devel)
    fi
    if [ "$BUILD_EXAMPLE_GRPC" = ON ]; then
        pkgs+=(grpc-devel grpc-plugins protobuf-devel protobuf-compiler)
    fi
    if [ "$BUILD_TOOLS" = ON ]; then
        pkgs+=(bcc-devel llvm-devel)
    fi
    if [ "$BUILD_KATRAN_TPR" = ON ]; then
        pkgs+=(bpftool)
    fi
    # CentOS Stream and RHEL keep some of these in EPEL and CRB.
    if [ ! -f /etc/fedora-release ]; then
        $SUDO dnf install -y epel-release dnf-plugins-core
        $SUDO dnf config-manager --set-enabled crb
    fi
    $SUDO dnf install -y "${pkgs[@]}"
}

# folly fetches its own dependencies with OVERRIDE_FIND_PACKAGE, which needs
# CMake 3.24, newer than Ubuntu 22.04's.
get_cmake() {
    local installed version=3.31.12 sha256 name
    installed=$(cmake --version | sed -n 's/^cmake version //p')
    if [ "$(printf '%s\n' 3.24 "$installed" | sort -V | head -1)" = 3.24 ]; then
        return
    fi
    case "$(uname -m)" in
      x86_64) sha256=0dc2e9a6860f06bf10bd8fadc03e35d9eeb4df46e33763a7e480e987758f385c ;;
      aarch64) sha256=83f8fd91d2038a56556e1400390fcfe42f79602940c494f6c6f1cdae7f9e7f40 ;;
    esac
    name=cmake-${version}-linux-$(uname -m)
    if [ ! -x "${DEPS_DIR}/${name}/bin/cmake" ]; then
        echo -e "${COLOR_GREEN}[ INFO ] Downloading CMake ${version} ${COLOR_OFF}"
        curl -fsSL -o "${DEPS_DIR}/${name}.tar.gz" \
          "https://github.com/Kitware/CMake/releases/download/v${version}/${name}.tar.gz"
        echo "${sha256}  ${DEPS_DIR}/${name}.tar.gz" | sha256sum -c
        tar -xzf "${DEPS_DIR}/${name}.tar.gz" -C "${DEPS_DIR}"
        rm "${DEPS_DIR}/${name}.tar.gz"
    fi
    export PATH="${DEPS_DIR}/${name}/bin:$PATH"
}

# Ubuntu 22.04's libbpf is 0.5, and katran is tested with 1.3, Ubuntu 24.04's,
# and newer. This builds the version getdeps pins, the way getdeps does.
get_libbpf() {
    local version=1.6.2 dir prefix
    if pkg-config --atleast-version=1.3 libbpf; then
        return
    fi
    dir=${DEPS_DIR}/libbpf-${version}
    prefix=${dir}/install
    if [ ! -f "${prefix}/lib/pkgconfig/libbpf.pc" ]; then
        echo -e "${COLOR_GREEN}[ INFO ] Building libbpf ${version} ${COLOR_OFF}"
        rm -rf "${dir}"
        curl -fsSL -o "${dir}.tar.gz" \
          "https://github.com/libbpf/libbpf/archive/refs/tags/v${version}.tar.gz"
        echo "16f31349c70764cba8e0fad3725cc9f52f6cf952554326aa0229daaa21ef4fbd  ${dir}.tar.gz" |
          sha256sum -c
        tar -xzf "${dir}.tar.gz" -C "${DEPS_DIR}"
        rm "${dir}.tar.gz"
        make -C "${dir}/src" -j "$NCPUS" install install_uapi_headers \
          BUILD_STATIC_ONLY=y PREFIX="${prefix}" LIBDIR="${prefix}/lib"
    fi
    export PKG_CONFIG_PATH="${prefix}/lib/pkgconfig${PKG_CONFIG_PATH:+:${PKG_CONFIG_PATH}}"
}

# Ubuntu's bpftool only runs on the kernel it was packaged for.
get_bpftool() {
    if [ ! -x "${INSTALL_DIR}/bin/bpftool" ]; then
        BPFTOOL_DIR="${DEPS_DIR}/bpftool"
        rm -rf "${BPFTOOL_DIR}"
        echo -e "${COLOR_GREEN}[ INFO ] Cloning bpftool repo ${COLOR_OFF}"
        git clone --depth 1 --recurse-submodules --shallow-submodules \
          https://github.com/libbpf/bpftool.git "${BPFTOOL_DIR}"
        make -C "${BPFTOOL_DIR}/src" -j "$NCPUS"
        mkdir -p "${INSTALL_DIR}/bin"
        cp "${BPFTOOL_DIR}/src/bpftool" "${INSTALL_DIR}/bin/bpftool"
    fi
    CMAKE_FLAGS+=(-DBPFOBJECT_BPFTOOL_EXE="${INSTALL_DIR}/bin/bpftool")
}

build_katran() {
    # A tree configured by the from-source version of this script finds the
    # folly it built in deps/.
    if grep -qs LIB_BPF_PREFIX "${KATRAN_BUILD_DIR}/CMakeCache.txt"; then
        rm -rf "${KATRAN_BUILD_DIR}"
    fi
    cmake -S "${ROOT_DIR}" -B "${KATRAN_BUILD_DIR}" "${CMAKE_FLAGS[@]}"
    cmake --build "${KATRAN_BUILD_DIR}" -j "$NCPUS"
    "${ROOT_DIR}"/build_bpf_modules_opensource.sh \
        -s "${ROOT_DIR}"                          \
        -b "${BUILD_DIR}"
    # The scripts in the root dir look for the BPF programs where CMake puts them.
    ln -sfn ../deps/bpfprog/bpf "${KATRAN_BUILD_DIR}/bpf"
}

test_katran() {
    ctest --test-dir "${KATRAN_BUILD_DIR}" --output-on-failure -j "$NCPUS"
}

if command -v apt-get >/dev/null; then
  get_packages_apt
  if [ "$BUILD_KATRAN_TPR" = ON ]; then
    get_bpftool
  fi
else
  get_packages_dnf
fi
get_cmake
get_libbpf
if [ -z "$INSTALL_DEPS_ONLY" ]; then
  build_katran
  test_katran
fi
