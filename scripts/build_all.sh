#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
CROSS_COMPILE=${CROSS_COMPILE:-mipsel-linux-gnu-}
BUILD_PROFILE=${BUILD_PROFILE:-${CAHOOK_BUILD_PROFILE:-saturn2-sfu}}

case "$BUILD_PROFILE" in
	saturn2-sfu|saturn2_sfu)
		BUILD_PROFILE=saturn2-sfu
		PROFILE_KERNEL_VERSION="4.14.172"
		PROFILE_LOCALVERSION=".saturn2-sfu-r2.1.3.0"
		PROFILE_VERMAGIC="4.14.172.saturn2-sfu-r2.1.3.0 mod_unload RLX 32BIT "
		PROFILE_RUNTIME=1
		;;
	saturn-sfpplus|saturn_sfpplus)
		BUILD_PROFILE=saturn-sfpplus
		PROFILE_KERNEL_VERSION="4.14.172"
		PROFILE_LOCALVERSION=".saturn-sfpplus-r1.2.0.1"
		PROFILE_VERMAGIC="4.14.172.saturn-sfpplus-r1.2.0.1 RLX 32BIT "
		PROFILE_RUNTIME=2
		;;
	ltf7263|ltf7263-sfpplus|saturn-sfpplus-44)
		# LTF7263 / XE-99S stock 10G-EPON firmware: kernel 4.4.198, same
		# saturn_sfpplus hardware (runtime profile 2) as the 4.14 base.
		# The 4.4.x tree is mandatory: cahook_core's pre-4.5 module-layout
		# branch reads struct module->module_core, whose offset only matches
		# when compiled against real 4.4 headers.
		BUILD_PROFILE=ltf7263
		PROFILE_KERNEL_VERSION="4.4.198"
		PROFILE_LOCALVERSION=".saturn-sfpplus-r1.0.2.9"
		PROFILE_VERMAGIC="4.4.198.saturn-sfpplus-r1.0.2.9 mod_unload RLX 32BIT "
		PROFILE_RUNTIME=2
		# 4.4 does not pull BUILD_BUG_ON_ZERO (used by ARRAY_SIZE) in
		# transitively via kernel.h the way 4.14 does. Force-include it at
		# the compiler so existing sources build unmodified; harmless on 4.14.
		PROFILE_EXTRA_KCFLAGS="-include linux/bug.h"
		;;
	*)
		echo "unsupported BUILD_PROFILE=$BUILD_PROFILE" >&2
		exit 2
		;;
esac

KERNEL_VERSION=${KERNEL_VERSION:-$PROFILE_KERNEL_VERSION}
KERNEL_DIR=${KERNEL_DIR:-"$HOME/cahook-build/linux-$KERNEL_VERSION"}
LOCALVERSION=${LOCALVERSION:-$PROFILE_LOCALVERSION}
VERMAGIC=${VERMAGIC:-$PROFILE_VERMAGIC}
CAHOOK_RUNTIME_PROFILE=${CAHOOK_RUNTIME_PROFILE:-$PROFILE_RUNTIME}
CAHOOK_KCFLAGS="-msoft-float -mabi=32 -DCAHOOK_DEFAULT_PLATFORM_PROFILE=$CAHOOK_RUNTIME_PROFILE ${PROFILE_EXTRA_KCFLAGS:-} ${KCFLAGS:-}"

kernel_modules()
{
	awk 'NF >= 2 && $1 !~ /^#/ { print $2 }' \
		"$ROOT/scripts/kernel_modules.txt"
}

if [ ! -f "$KERNEL_DIR/Makefile" ]; then
	mkdir -p "$(dirname "$KERNEL_DIR")"
	archive="$(dirname "$KERNEL_DIR")/linux-$KERNEL_VERSION.tar.xz"
	if [ ! -f "$archive" ]; then
		curl -L --fail \
			"https://cdn.kernel.org/pub/linux/kernel/v4.x/linux-$KERNEL_VERSION.tar.xz" \
			-o "$archive"
	fi
	tar -C "$(dirname "$KERNEL_DIR")" -xf "$archive"
fi

make -C "$KERNEL_DIR" ARCH=mips CROSS_COMPILE="$CROSS_COMPILE" \
	HOSTCFLAGS="-fcommon" decstation_defconfig

scripts="$KERNEL_DIR/scripts/config"
"$scripts" --file "$KERNEL_DIR/.config" --enable MODULES
"$scripts" --file "$KERNEL_DIR/.config" --enable MODULE_UNLOAD
"$scripts" --file "$KERNEL_DIR/.config" --disable MODVERSIONS
"$scripts" --file "$KERNEL_DIR/.config" --disable SMP
"$scripts" --file "$KERNEL_DIR/.config" --disable 64BIT
"$scripts" --file "$KERNEL_DIR/.config" --enable CPU_R3000
"$scripts" --file "$KERNEL_DIR/.config" --disable CPU_MIPS32_R2
"$scripts" --file "$KERNEL_DIR/.config" \
	--set-str LOCALVERSION "$LOCALVERSION"
"$scripts" --file "$KERNEL_DIR/.config" --disable LOCALVERSION_AUTO

make -C "$KERNEL_DIR" ARCH=mips CROSS_COMPILE="$CROSS_COMPILE" \
	HOSTCFLAGS="-fcommon" \
	olddefconfig prepare modules_prepare

make -C "$KERNEL_DIR" M="$ROOT/kernel" ARCH=mips \
	CROSS_COMPILE="$CROSS_COMPILE" \
	HOSTCFLAGS="-fcommon" \
	KCFLAGS="$CAHOOK_KCFLAGS" modules
make -C "$ROOT/user" CROSS_COMPILE="$CROSS_COMPILE" \
	CC="${CROSS_COMPILE}gcc" clean all

mkdir -p "$ROOT/build"
for module in $(kernel_modules); do
	cp "$ROOT/kernel/$module.ko" "$ROOT/build/"
done
cp "$ROOT/user/cahookctl" "$ROOT/build/"

cat > "$ROOT/build/profile.env" <<EOF
BUILD_PROFILE=$BUILD_PROFILE
LOCALVERSION=$LOCALVERSION
VERMAGIC=$VERMAGIC
CAHOOK_RUNTIME_PROFILE=$CAHOOK_RUNTIME_PROFILE
EOF

for module in $(kernel_modules); do
	python3 "$ROOT/scripts/patch_vermagic.py" \
		"$ROOT/build/$module.ko" "$VERMAGIC"
done

"${CROSS_COMPILE}readelf" -h "$ROOT/build/cahook_core.ko"
for module in $(kernel_modules); do
	"${CROSS_COMPILE}readelf" -p .modinfo "$ROOT/build/$module.ko"
done
"${CROSS_COMPILE}readelf" -h "$ROOT/build/cahookctl"
