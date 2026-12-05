#!/bin/bash

date +%s%3N
sudo ./ebpf/stop_trace
date +%s%3N
sudo rmmod ekcfi
date +%s%3N
sudo rm /sys/fs/bpf/call_map /sys/fs/bpf/trace_ke_rodata
