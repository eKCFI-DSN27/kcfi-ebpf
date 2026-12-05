#!/usr/bin/env bash

set -euo pipefail

sudo apt-get install -y libevent-dev libssl-dev

if [ -z "$EKCFI_WORKDIR" ]; then
    echo "Error: EKCFI_WORKDIR environment variable is not set."
    exit 1
fi

MEMTIER_ROOT=$EKCFI_WORKDIR/kcfi-ebpf/benchmarks/memtier_benchmark
MEMTIER_EXEC="$MEMTIER_ROOT/memtier_benchmark"
REDIS_ROOT=$EKCFI_WORKDIR/kcfi-ebpf/benchmarks/redis
REDIS_EXEC="$REDIS_ROOT/src/redis-server"

yesno() {
    while true; do
        read -p "$1 [y/n]: " yn
        yn=${yn:-y}
        case $yn in
            [Yy]* ) echo "y"; break;;
            [Nn]* ) echo "n"; break;;
            * ) echo "Please answer yes or no.";;
        esac
    done
}

noyes() {
    while true; do
        read -p "$1 [y/n]: " yn
        yn=${yn:-n}
        case $yn in
            [Yy]* ) echo "y"; break;;
            [Nn]* ) echo "n"; break;;
            * ) echo "Please answer yes or no.";;
        esac
    done
}

PWD=$(pwd)

SETUP_MEMTIER="n"
if [ ! -d "$MEMTIER_ROOT" ]; then
    SETUP_MEMTIER=$(yesno "memtier_benchmark repository is not found in $MEMTIER_ROOT. Do you want to clone it?")
    if [ "$SETUP_MEMTIER" = "n" ]; then
        echo "memtier_benchmark is required. Exiting."
        exit 1
    fi
fi

BUILD_MEMTIER="n"
if [ ! -f "$MEMTIER_EXEC" ]; then
    BUILD_MEMTIER=$(yesno "memtier_benchmark is not built. Do you want to build it?")
    if [ "$BUILD_MEMTIER" = "n" ]; then
        echo "memtier_benchmark executable is required. Exiting."
        exit 1
    fi
fi

SETUP_REDIS="n"
if [ ! -d "$REDIS_ROOT" ]; then
    SETUP_REDIS=$(yesno "redis is not found in $REDIS_ROOT. Do you want to clone it?")
    if [ "$SETUP_REDIS" = "n" ]; then
        echo "redis is required. Exiting."
        exit 1
    fi
fi

BUILD_REDIS="n"
if [ ! -f "$REDIS_EXEC" ]; then
    BUILD_REDIS=$(yesno "redis is not built. Do you want to build it?")
    if [ "$BUILD_REDIS" = "n" ]; then
        echo "redis executable is required. Exiting."
        exit 1
    fi
fi

if [ "$SETUP_MEMTIER" = "y" ]; then
    echo "Cloning memtier_benchmark into $MEMTIER_ROOT..."
    git clone https://github.com/redis/memtier_benchmark.git "$MEMTIER_ROOT"
fi

if [ "$BUILD_MEMTIER" = "y" ]; then
    echo "Building memtier_benchmark..."
    cd "$MEMTIER_ROOT"

    if [ -f "$MEMTIER_ROOT/Makefile" ]; then
        make distclean
    fi
    autoreconf -ivf
    ./configure
    make -j$(nproc)

    cd "$PWD"
fi

if [ "$SETUP_REDIS" = "y" ]; then
    echo "Cloning redis into $REDIS_ROOT..."
    git clone https://github.com/redis/redis.git "$REDIS_ROOT"
fi

if [ "$BUILD_REDIS" = "y" ]; then
    echo "Building redis..."
    cd "$REDIS_ROOT"
    export BUILD_TLS=yes DISABLE_WERRORS=yes
    make -j "$(nproc)" all
    cd "$PWD"
fi
