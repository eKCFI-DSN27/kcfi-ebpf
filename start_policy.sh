#!/bin/bash

set -ex

sudo sh -c 'echo 1 > /sys/devices/system/cpu/intel_pstate/no_turbo'
sudo sh -c 'echo performance | tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor'

#echo -n 'start'
# milliseconds since epoch
date +%s%3N
sudo insmod mod/ekcfi.ko
date +%s%3N
sudo ebpf/policy
date +%s%3N
#sudo ekcfi_test/target/release/ekcfi_test --mode trace --vmlinux linux/vmlinux
# sudo ekcfi_test/target/release/ekcfi_test --mode trace --cfi ec/cfi_data.test.txt
sudo ekcfi_test/target/release/ekcfi_test --mode trace --cfi ec/cfi_data_min.test.txt
#echo -n 'end'
date +%s%3N
