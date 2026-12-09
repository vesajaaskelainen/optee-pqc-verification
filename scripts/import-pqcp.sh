#!/bin/bash
# SPDX-License-Identifier: BSD-2-Clause
#
# Import (or verify) the PQ Code Package libraries vendored into optee_os.
#
#   import-pqcp.sh import <optee_os> [lib...]   copy pinned upstream into optee_os
#   import-pqcp.sh verify <optee_os> [lib...]   check vendored tree == pinned upstream
#
# The vendored copy is upstream's library directory (mlkem/ or mldsa/) with
# native backends for architectures OP-TEE does not run on removed. Nothing
# else is modified, so upstream's CBMC / HOL-Light proofs apply unchanged; all
# OP-TEE adaptation lives in the files next to the vendored directory.
#
# A tag of "-" fetches the pinned commit itself (a project without releases
# yet). A libdir of "@dir" takes the C sources and headers at the top of the
# upstream tree (not its tests, proofs or build files) into dir/.
set -euo pipefail

# name  repo  tag  commit  libdir
PINS=(
"mlkem-native https://github.com/pq-code-package/mlkem-native.git v2.1.0 4d69d6b0358e678e3a694ea1bb8404a41770f68e mlkem"
"mldsa-native https://github.com/pq-code-package/mldsa-native.git v2.1.0 c9999d77599a9f0f0281ad745ad59a83f177b22c mldsa"
"slhdsa-c https://github.com/pq-code-package/slhdsa-c.git - dbfe42e6b0268ba31d568166550ee5bffa3be67d @slhdsa"
)

# Paths (relative to libdir) removed from the import: native backends for
# architectures OP-TEE does not support. aarch64 is kept.
PRUNE=(
src/native/x86_64 src/native/ppc64le src/native/riscv64 src/native/rv32im
src/fips202/native/x86_64 src/fips202/native/armv81m
)

die() { echo "error: $*" >&2; exit 1; }

[ $# -ge 2 ] || die "usage: $0 import|verify <optee_os> [lib...]"
mode=$1; optee_os=$(realpath "$2"); shift 2
[ -d "$optee_os/core/lib" ] || die "$optee_os is not an optee_os tree"
cache=${PQCP_CACHE:-$(dirname "$(realpath "$0")")/../upstream}
mkdir -p "$cache"

fetch() { # name repo tag commit -> prints checkout dir
	local d="$cache/$1"
	if [ ! -d "$d/.git" ]; then
		if [ "$3" = - ]; then
			git init -q "$d" >&2
			git -C "$d" fetch -q --depth 1 "$2" "$4" >&2
			git -C "$d" checkout -q FETCH_HEAD >&2
		else
			git clone -q --depth 1 --branch "$3" "$2" "$d" >&2
		fi
	fi
	local got
	got=$(git -C "$d" rev-parse HEAD)
	[ "$got" = "$4" ] || die "$1: $3 is $got, expected pinned $4"
	[ -z "$(git -C "$d" status --porcelain)" ] || die "$1: upstream checkout is dirty"
	echo "$d"
}

stage() { # src libdir -> prints staged dir
	local s
	s=$(mktemp -d)
	if [ "${2#@}" != "$2" ]; then
		mkdir "$s/${2#@}"
		cp -a "$1"/*.c "$1"/*.h "$s/${2#@}/"
	else
		cp -a "$1/$2" "$s/"
		for p in "${PRUNE[@]}"; do rm -rf "${s:?}/$2/$p"; done
	fi
	echo "$s"
}

rc=0
for pin in "${PINS[@]}"; do
	read -r name repo tag commit spec <<<"$pin"
	libdir=${spec#@}
	if [ $# -gt 0 ] && [[ ! " $* " =~ " $name " ]]; then continue; fi
	src=$(fetch "$name" "$repo" "$tag" "$commit")
	st=$(stage "$src" "$spec")
	dst="$optee_os/core/lib/$name/$libdir"
	case $mode in
	import)
		rm -rf "$dst"; mkdir -p "$(dirname "$dst")"
		cp -a "$st/$libdir" "$dst"
		cp "$src/LICENSE" "$optee_os/core/lib/$name/LICENSE"
		echo "$name: imported $tag ($commit) -> ${dst#$optee_os/}"
		;;
	verify)
		if diff -r "$st/$libdir" "$dst" >/dev/null &&
		   cmp -s "$src/LICENSE" "$optee_os/core/lib/$name/LICENSE"; then
			echo "$name: OK, identical to $tag ($commit)"
		else
			echo "$name: MISMATCH against $tag ($commit):"
			diff -rq "$st/$libdir" "$dst" || true
			rc=1
		fi
		;;
	*) die "unknown mode $mode" ;;
	esac
	rm -rf "$st"
done
exit $rc
