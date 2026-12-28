#!/bin/bash
#
# Copyright (C) 2006-2026 wolfSSL Inc.
#
# This file is part of wolfProvider.
#
# wolfProvider is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# wolfProvider is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
#
# Build wolfProvider with WP_ALLOW_NON_FIPS off and on, test both builds and
# compare what each one allows.

set -o pipefail

SRC_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )/.." &> /dev/null && pwd )"
OPENSSL_DIR=${OPENSSL_INSTALL_DIR:-"${SRC_DIR}/openssl-install"}
WOLFSSL_DIR=${WOLFSSL_INSTALL_DIR:-"${SRC_DIR}/wolfssl-install"}
JOBS=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)
JOBS=$(( (JOBS + 1) / 2 ))
WORK_DIR=
KEEP=0
BUILD_ARGS=()

usage() {
    echo "Usage: $0 [options] [build-wolfprovider.sh options]"
    echo "  --openssl=DIR   OpenSSL install to use (default: openssl-install)"
    echo "  --wolfssl=DIR   wolfSSL FIPS v7 or FIPS Ready install to use"
    echo "                  (default: wolfssl-install)"
    echo "  --keep          Keep the two build directories"
    echo "Other options go to build-wolfprovider.sh, which then builds OpenSSL"
    echo "and wolfSSL first, for example:"
    echo "  $0 --fips-bundle=DIR --fips-check=ready"
}

for arg in "$@"; do
    case "$arg" in
        --openssl=*) OPENSSL_DIR="${arg#*=}" ;;
        --wolfssl=*) WOLFSSL_DIR="${arg#*=}" ;;
        --keep)      KEEP=1 ;;
        --help|-h)   usage; exit 0 ;;
        *)           BUILD_ARGS+=("$arg") ;;
    esac
done

if [ ${#BUILD_ARGS[@]} -gt 0 ]; then
    # Build in what v7 does not approve, so the flag has it to turn back on.
    : "${WOLFSSL_EXTRA_CONFIG_OPTS:=--enable-des3 --enable-md5 --enable-dh \
--enable-x963kdf --enable-curve25519 --enable-curve448}"
    WOLFSSL_EXTRA_CONFIG_OPTS="$WOLFSSL_EXTRA_CONFIG_OPTS" \
        "${SRC_DIR}/scripts/build-wolfprovider.sh" "${BUILD_ARGS[@]}" || exit 1
fi

# The builds run in other directories.
for var in OPENSSL_DIR WOLFSSL_DIR; do
    dir=$(cd "${!var}" 2>/dev/null && pwd) || {
        echo "ERROR: ${!var} is not a directory"
        exit 1
    }
    printf -v "$var" '%s' "$dir"
done

fips_major=$(printf '%s\n' '#include <wolfssl/options.h>' \
    '#include <wolfssl/wolfcrypt/settings.h>' \
    'fips_major HAVE_FIPS_VERSION' |
    ${CC:-cc} $CPPFLAGS $CFLAGS -I"${WOLFSSL_DIR}/include" -E -P - 2>/dev/null |
    awk '$1 == "fips_major" { print $2 }')
if ! [ "$fips_major" -ge 7 ] 2>/dev/null; then
    echo "ERROR: ${WOLFSSL_DIR} is not a wolfSSL FIPS v7 or FIPS Ready install"
    exit 1
fi

WORK_DIR=$(mktemp -d) || exit 1
cleanup() {
    if [ "$KEEP" = 1 ]; then
        echo "Builds and logs: ${WORK_DIR}"
    else
        rm -rf "${WORK_DIR}"
    fi
}
trap cleanup EXIT

case "$(cd "$WORK_DIR" && pwd -P)/" in
    "$(cd "$SRC_DIR" && pwd -P)"/*)
        echo "ERROR: set TMPDIR to a directory outside the source tree"
        exit 1 ;;
esac

# Each build gets its own copy of the source, so both can run at once.
build_and_test() {
    local dir="${WORK_DIR}/$1"
    local lib_path

    mkdir -p "$dir" || return 1
    (cd "$SRC_DIR" && tar -cf - --exclude='./.git' --exclude='./*-install' \
        --exclude='./*-source' --exclude='./config.status' --exclude='*.o' \
        --exclude='*.lo' --exclude='*.la' --exclude='.libs' --exclude='.deps' \
        --exclude='*.log' --exclude='*.trs' .) | tar -xf - -C "$dir" || return 1
    cd "$dir" || return 1
    lib_path="${OPENSSL_DIR}/lib64:${OPENSSL_DIR}/lib:${WOLFSSL_DIR}/lib"
    export LD_LIBRARY_PATH="${lib_path}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    export DYLD_LIBRARY_PATH="$lib_path"
    { ./autogen.sh &&
      ./configure --with-openssl="$OPENSSL_DIR" --with-wolfssl="$WOLFSSL_DIR" \
          CFLAGS="${CFLAGS:--g -O2} $2" &&
      make -j"$JOBS"; } > build.log 2>&1 || return 2
    make check > check.log 2>&1 || return 3
}

echo "wolfSSL: ${WOLFSSL_DIR} (FIPS v${fips_major})"
echo "Building and testing with WP_ALLOW_NON_FIPS off and on"
(build_and_test off "-UWP_ALLOW_NON_FIPS") &
off_pid=$!
(build_and_test on "-DWP_ALLOW_NON_FIPS") &
on_pid=$!
wait $off_pid; off_rc=$?
wait $on_pid; on_rc=$?

failed=0
for flag in off on; do
    rc=$off_rc
    [ $flag = on ] && rc=$on_rc
    log="${WORK_DIR}/${flag}/test/unit.log"
    if [ $rc -eq 1 ] || [ $rc -eq 2 ]; then
        echo "FAIL: the build with the flag $flag failed"
        tail -20 "${WORK_DIR}/${flag}/build.log" 2>/dev/null
        failed=1
    else
        echo "Unit tests, flag $flag:" \
            "$(grep -a -c '^#### SUCCESS' "$log") passed," \
            "$(grep -a -c '^#### FAILED' "$log") failed"
        grep -a '^#### FAILED' "$log"
        [ $rc -eq 0 ] || failed=1
    fi
done

# "flag" rows are refused with the flag off and work with it on, unless wolfSSL
# was built without the algorithm. "approved" rows always work. "module" rows
# are refused with the flag off, and wolfCrypt decides with it on.
awk -F': ' '
    !/^FIPS policy: / { next }
    { row = $3 }
    $2 == "approved" { approved[row] = 1 }
    FNR == NR {
        if (!(row in off)) { off[row] = $4 }
        else if (off[row] != $4) { off[row] = "mixed" }
        next
    }
    $2 == "module" { module[row] = 1 }
    !(row in on) { rows[++n] = row; on[row] = $4 }
    on[row] != $4 { on[row] = "mixed" }
    END {
        for (row in off) {
            if (!(row in on)) { rows[++n] = row }
        }
        printf "\n%-52s %-9s %-9s %s\n", "Use", "Flag off", "Flag on", "Result"
        for (i = 1; i <= n; i++) {
            row = rows[i]
            a = (row in off) ? off[row] : "missing"
            b = (row in on) ? on[row] : "missing"
            if (row in approved) {
                good = (a == "works") && (b == "works")
            }
            else {
                good = (a == "refused") && ((b == "works") ||
                    (b == "absent") ||
                    ((row in module) && (b == "refused")))
            }
            note = good ? "pass" : "FAIL"
            if (good && (b == "refused")) {
                note = "pass (wolfCrypt refuses it)"
            }
            if (good && (b == "absent")) {
                note = "pass (not in this wolfSSL build)"
            }
            printf "%-52s %-9s %-9s %s\n", row, a, b, note
            bad += !good
        }
        printf "\n%d uses compared, %d wrong\n", n, bad
        exit (n == 0) || (bad > 0)
    }' "${WORK_DIR}/off/test/unit.log" "${WORK_DIR}/on/test/unit.log" ||
    failed=1

if [ $failed -eq 0 ]; then
    echo "PASS: WP_ALLOW_NON_FIPS off refuses, on allows"
else
    KEEP=1
    echo "FAIL"
fi
exit $failed
