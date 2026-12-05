#!/bin/bash

set -ex

sudo insmod mod/ekcfi.ko
sudo ebpf/trace
cd linux
sudo ../ekcfi_test/target/release/ekcfi_test -mtrace --vmlinux vmlinux
cd -
