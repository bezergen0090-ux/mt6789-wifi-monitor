#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
KERNEL_SRC=${KERNEL_SRC:-$ROOT/.build/linux-5.10}
CLANG_DIR=${CLANG_DIR:-$ROOT/.build/clang}
JOBS=${JOBS:-$(nproc)}

export PATH="$CLANG_DIR/bin:$PATH"
export ARCH=arm64
export LLVM=1
export CROSS_COMPILE=aarch64-linux-gnu-

test -f "$KERNEL_SRC/Makefile"
test -x "$CLANG_DIR/bin/clang"

cp "$ROOT/device/config" "$KERNEL_SRC/.config"
sed -i 's/^CONFIG_TRIM_UNUSED_KSYMS=y/# CONFIG_TRIM_UNUSED_KSYMS is not set/; s/^CONFIG_UNUSED_KSYMS_WHITELIST=.*/CONFIG_UNUSED_KSYMS_WHITELIST=""/' "$KERNEL_SRC/.config"
make -C "$KERNEL_SRC" olddefconfig
make -C "$KERNEL_SRC" modules_prepare -j"$JOBS"

awk '{n=$3; sub(/^__crc_/,"",n); printf "0x%s\t%s\tvmlinux\tEXPORT_SYMBOL_GPL\t\n",$1,n}' \
    "$ROOT/device/crc.txt" > "$KERNEL_SRC/Module.symvers"

make -C "$ROOT/src" KDIR="$KERNEL_SRC" -j"$JOBS"

EXPECT=$(awk '$3=="__crc_module_layout"{print $1}' "$ROOT/device/crc.txt")
expect=${EXPECT#0x}
for ko in "$ROOT/src/monx.ko" "$ROOT/src/monx4.ko"; do
    test -f "$ko"
    crc=$(modprobe --dump-modversions "$ko" | awk '$2=="module_layout"{print $1}')
    got=${crc#0x}
    echo "$(basename "$ko"): module_layout=$crc expected=0x$expect"
    test "${got: -8}" = "${expect: -8}"
    modinfo "$ko" | grep -E '^(filename|license|vermagic|name):' || true
done

cp "$ROOT/src/monx.ko" "$ROOT/src/monx4.ko" "$ROOT/android/app/src/main/assets/"
cp "$ROOT/src/monx.ko" "$ROOT/src/monx4.ko" "$ROOT/prebuilt/"
