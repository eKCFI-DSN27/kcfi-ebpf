#! /bin/bash
set -ex

cd $EKCFI_WORKDIR/typm
bear -- make -j
