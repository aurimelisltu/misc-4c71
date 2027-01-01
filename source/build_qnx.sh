#!/bin/sh
# Builds ../build/qnx/hoststage for the head unit (QNX 6.5 x86) with Zig, the way backend/mkhostpkg/build_qnx.sh does.
set -e
cd "$(dirname "$0")"; R=../../../..; B=$R/Updaters/backend/mkhostpkg; T=../build/qnx; mkdir -p $T/cache
Z=${ZIG:-$R/downloads/zig/zig-aarch64-macos-0.15.2/zig}; LIBC=${LIBC:-$R/nbt-kopija/failai/boot/lib/libc.so.3}
export ZIG_LOCAL_CACHE_DIR="$PWD/$T/cache" ZIG_GLOBAL_CACHE_DIR="$PWD/$T/cache"
CPU="-target x86-freestanding-none -mcpu=i686 -ffreestanding -fno-stack-protector -fno-sanitize=all -mno-sse -mno-mmx -std=gnu11 -O2"
LD="$Z ld.lld -m elf_i386 --hash-style=sysv"
python3 -I $R/Updaters/net/tools/libc_names.py $LIBC > $T/names.txt
for f in hoststage.c hints.c $B/inflate.c $B/sha256.c; do "$Z" cc $CPU -DHEAD_UNIT -I$B -fno-pic -fno-builtin -Wall -Wextra -Werror -c $f -o $T/$(basename $f .c).o; done
"$Z" cc $CPU -fno-pic -c $R/priedas-next/games/qnx/start.S -o $T/start.o
$LD -r -o $T/all.o $T/start.o $T/hoststage.o $T/hints.o $T/inflate.o $T/sha256.o
nm -u $T/all.o | sed -e 's/^.*: *//' -e 's/^ *U *//' | grep -v -e '^_GLOBAL_OFFSET_TABLE_' -e '^$' | sort -u > $T/need.txt
for x in $(cat $T/need.txt); do grep -q -x "$x" $T/names.txt || { echo "\"$x\" is not in the head unit's C library"; exit 1; }; done
sed 's/.*/void &(void){}/' $T/need.txt > $T/stub.c; "$Z" cc $CPU -w -fPIC -fno-builtin -c $T/stub.c -o $T/stub.o; $LD -shared -soname libc.so.3 -o $T/libc.so.3 $T/stub.o
$LD -o $T/hoststage --dynamic-linker=/usr/lib/ldqnx.so.2 -z norelro -z nognustack -z max-page-size=4096 -z lazy --no-rosegment --no-eh-frame-hdr --allow-shlib-undefined \
  --gc-sections --image-base=0x08048000 -s $T/all.o $T/libc.so.3
python3 -I $R/Updaters/net/tools/elf_size.py $T/hoststage
