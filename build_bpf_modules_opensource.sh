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

set -xeo pipefail
# this script must be run inside katran's project root
# if you are adding new bpf prog, list it in katran/lib/bpf/CMakeLists.txt

# By default it is called from the build dir.
# Optionally BUILD_DIR and SRC_DIR args can be supplied
usage() {
cat 1>&2 <<EOF

Usage ${0##*/} [-h|?] [-s SRC_DIR] [-b BUILD_DIR] [-d DEFINES]
  -s SRC_DIR                     (optional): Path to source dir for katran
  -b BUILD_DIR                   (optional): Path to build dir for katran
  -d DEFINES                     (optional): Specify custom defines for bpf program
  -h|?                                       Show this help message
EOF
}

while getopts ":hb:s:d:" arg; do
  case $arg in
    b)
      BUILD_DIR="${OPTARG}"
      ;;
    s)
      SRC_DIR="${OPTARG}"
      ;;
    d)
      DEFINES="${OPTARG}"
      ;;
    h) # Display help.
      usage
      exit 0
      ;;
    *) # Unknown flags, such as the old -m, are ignored.
      ;;
  esac
done
shift $((OPTIND -1))

# Validate required parameters
if [ -z "${BUILD_DIR-}" ] ; then
  echo -e "[ INFO ] BUILD_DIR is not set. So setting it as default to $(pwd)"
  BUILD_DIR="$(pwd)/_build/"
fi

# Validate required parameters
if [ -z "${SRC_DIR-}" ] ; then
  echo -e "[ INFO ] SRC_DIR is not set. So setting it as default to $(pwd) "
  SRC_DIR="$(pwd)"
fi

# CMake writes the programs to bpf/ under its build dir.
BPF_BUILD_DIR="${BUILD_DIR}/deps/bpfprog"
rm -rf "${BPF_BUILD_DIR}"
cmake -S "${SRC_DIR}" -B "${BPF_BUILD_DIR}" -DKATRAN_BPF_ONLY=ON \
  -DKATRAN_BPF_EXTRA_FLAGS="${DEFINES}"
cmake --build "${BPF_BUILD_DIR}" -j "$(nproc)"
echo "BPF BUILD COMPLETED"
