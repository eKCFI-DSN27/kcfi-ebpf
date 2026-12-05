#!/bin/bash
set -ex

sudo apt install -yq unzip
cd $EKCFI_WORKDIR/KallGraph
cd SVF
export LLVM_DIR="$EKCFI_WORKDIR/kcfi-ebpf/llvm-project/build/"
# Z3, SVF, MLTA
source build.sh
cd ..

# FIXME after sourcing that freaking script my Bash completion will quit
# the session............
#
# Apparently build.sh has a line of "set -e". We should really get rid of
# this madness soon. (1) Does SVF itself rely on features of "source build.sh"
# that don't work for "bash build.sh" (2) Does later steps rely on e.g., exported
# environment in build.sh?

# set +e

rm -rf build
mkdir build
cd build
cmake .. -DCMAKE_BUILD_TYPE=Release
make -j
