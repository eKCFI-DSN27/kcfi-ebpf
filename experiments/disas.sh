#!/bin/bash
set -ex

#
# Utility script to disassemble a function of the running Linux
#

FUNC_NAME=${1:-"pg_t1_target_0"}

TEXT_VA=0x$( grep " $FUNC_NAME\$" /proc/kallsyms | awk '{ print $1 }' )
TEXT_VA2=0x$( awk -v fn="$FUNC_NAME" 'found { print $1; exit } $3 == fn { found = 1 }' /proc/kallsyms )

TEXT_OFFSET=$( readelf -W --segments /proc/kcore |\
               grep '^  LOAD' |\
               awk '{ print $2; }' |\
               head -2 | tail -1 )
# echo TEXT_OFFSET: $TEXT_OFFSET
TEXT_VA_START=$( readelf -W --segments /proc/kcore |\
                 grep '^  LOAD' |\
                 awk '{ print $3; }' |\
                 head -2 | tail -1 )
# echo TEXT_VA_START: $TEXT_VA_START

TMP_SLICE=$(mktemp)

dd if=/proc/kcore of=$TMP_SLICE bs=1 \
   skip=$((TEXT_VA-TEXT_VA_START+TEXT_OFFSET)) \
   count=$((TEXT_VA2-TEXT_VA)) status=none

objdump -b binary -m i386:x86-64 -D $TMP_SLICE --adjust-vma=$TEXT_VA
rm -rf $TMP_SLICE
