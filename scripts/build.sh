#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the pinned dependencies and the benchmark programs.
#
#   scripts/build.sh [opt] [ref]      (default: both)
#   scripts/build.sh sources          only fetch liboqs and oqs-provider
#
# opt: liboqs tuned for this CPU, using its optimised implementations.
# ref: portable C only, with liboqs's own AES, SHA-2 and SHA-3.
#
# Environment:
#   DEPS_DIR           where everything goes (default: .deps in the repository)
#   JOBS               parallel compile jobs (default: all CPUs)
#   BENCH_OPT_TARGET   -march/-mcpu value for opt (default: auto, i.e. native)
#   CC                 C compiler
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
deps=${DEPS_DIR:-$root/.deps}
jobs=${JOBS:-$(getconf _NPROCESSORS_ONLN)}
opt_target=${BENCH_OPT_TARGET:-auto}
# shellcheck source=config/versions.env
. "$root/config/versions.env"

if [ $# -eq 0 ]; then
	set -- opt ref
fi
for build in "$@"; do
	case $build in
	opt | ref | sources) ;;
	*)
		echo "unknown build '$build' (expected opt, ref or sources)" >&2
		exit 2
		;;
	esac
done

fetch() {
	local name=$1 repo=$2 commit=$3 dir=$deps/src/$1
	if [ "$(git -C "$dir" rev-parse HEAD 2>/dev/null || true)" = "$commit" ]; then
		return
	fi
	echo "== fetching $name at $commit"
	rm -rf "$dir"
	mkdir -p "$dir"
	git -C "$dir" init -q
	git -C "$dir" fetch -q --depth 1 "$repo" "$commit"
	git -C "$dir" checkout -q --detach FETCH_HEAD
}

# up_to_date FILE VALUE: whether a component was already built from VALUE.
up_to_date() {
	[ "$(cat "$1" 2>/dev/null || true)" = "$2" ]
}

compiler=${CC:-cc}
compiler_version=$("$compiler" --version | head -n 1)

build_openssl() {
	local prefix=$deps/openssl stamp=$deps/openssl/.stamp
	local want="$OPENSSL_COMMIT $compiler_version"
	if up_to_date "$stamp" "$want"; then
		return
	fi
	fetch openssl "$OPENSSL_REPO" "$OPENSSL_COMMIT"
	echo "== building OpenSSL $OPENSSL_VERSION"
	rm -rf "$prefix" "$deps/build/openssl"
	mkdir -p "$deps/build/openssl"
	(
		cd "$deps/build/openssl"
		"$deps/src/openssl/config" --prefix="$prefix" --libdir=lib no-tests no-docs >config.log
		make -j"$jobs" >build.log
		make install_sw install_ssldirs >install.log
	)
	echo "$want" >"$stamp"
}

build_liboqs() {
	local build=$1 prefix=$deps/liboqs-$1 machine target ids want
	local options=()
	machine=$(uname -m)
	if [ "$build" = opt ]; then
		target=$opt_target
		options+=(-DOQS_USE_OPENSSL=ON -DOPENSSL_ROOT_DIR="$deps/openssl")
	else
		target=generic
		options+=(-DOQS_USE_OPENSSL=OFF)
		case $machine in
		aarch64 | arm64)
			# "generic" still enables NEON and the crypto extensions on 64-bit Arm.
			options+=(
				-DOQS_USE_ARM_NEON_INSTRUCTIONS=OFF -DOQS_USE_ARM_AES_INSTRUCTIONS=OFF
				-DOQS_USE_ARM_SHA2_INSTRUCTIONS=OFF -DOQS_USE_ARM_SHA3_INSTRUCTIONS=OFF
			)
			;;
		esac
	fi
	ids=$(awk -F, 'NR == 1 { for (i = 1; i <= NF; i++) if ($i == "liboqs_id") c = i; next }
		$c != "" { printf "%sSIG_%s", sep, $c; sep = ";" }' "$root/config/algorithms.csv")
	want="$LIBOQS_COMMIT $OPENSSL_COMMIT $target $compiler_version ${options[*]} $ids"
	if up_to_date "$prefix/.stamp" "$want"; then
		return
	fi
	fetch liboqs "$LIBOQS_REPO" "$LIBOQS_COMMIT"
	echo "== building liboqs ($build, target $target)"
	rm -rf "$prefix" "$deps/build/liboqs-$build"
	cmake -S "$deps/src/liboqs" -B "$deps/build/liboqs-$build" \
		-DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib \
		-DOQS_DIST_BUILD=OFF -DOQS_BUILD_ONLY_LIB=ON -DOQS_OPT_TARGET="$target" \
		-DOQS_MINIMAL_BUILD="$ids" "${options[@]}" >/dev/null
	cmake --build "$deps/build/liboqs-$build" --parallel "$jobs" --target install >/dev/null
	echo "$want" >"$prefix/.stamp"
}

build_harness() {
	local build=$1 out=$deps/bin-$1 target=$opt_target
	[ "$build" = ref ] && target=generic
	cmake -S "$root" -B "$out" -DCMAKE_BUILD_TYPE=Release -DBENCH_WERROR="${BENCH_WERROR:-OFF}" \
		-DOPENSSL_ROOT_DIR="$deps/openssl" -Dliboqs_DIR="$deps/liboqs-$build/lib/cmake/liboqs" >/dev/null
	cmake --build "$out" --parallel "$jobs"
	cat >"$out/build-info.env" <<EOF
BUILD=$build
OPT_TARGET=$target
COMPILER=$compiler_version
OPENSSL_VERSION=$OPENSSL_VERSION
OPENSSL_COMMIT=$OPENSSL_COMMIT
LIBOQS_COMMIT=$LIBOQS_COMMIT
OQSCONFIG=$deps/liboqs-$build/include/oqs/oqsconfig.h
EOF
}

mkdir -p "$deps"
if [ "$*" = sources ]; then
	fetch liboqs "$LIBOQS_REPO" "$LIBOQS_COMMIT"
	fetch oqs-provider "$OQSPROVIDER_REPO" "$OQSPROVIDER_COMMIT"
	exit
fi
build_openssl
for build in "$@"; do
	[ "$build" = sources ] && continue
	build_liboqs "$build"
	build_harness "$build"
done
echo "== done"
