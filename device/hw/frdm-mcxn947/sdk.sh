#!/bin/sh
# Device SDK of o4d on FRDM-MCXN947 (Cortex-M33, non-secure, bare metal):
# wolfSSL and wolfCert as static libraries in build/mcxn/sdk, wolfIP as
# source in deps/mcxn/wolfip. Same feature set as the sim's /opt/o4d-sdk
# (docker/base/Dockerfile), plus what bare metal needs: no sockets (wolfCert
# and wolfSSL run on o4d_io), entropy from the secure side (o4d_rand_seed:
# psa_generate_random), no threads, no file system.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
LIBS=$ROOT/deps/mcxn
SDK=$ROOT/build/mcxn/sdk
export LIBTOOLIZE=${LIBTOOLIZE:-glibtoolize}
ARCH="-mcpu=cortex-m33 -mthumb -mfloat-abi=soft"
CFLAGS="$ARCH -Os -ffunction-sections -fdata-sections -g -Wno-nested-externs"
LDFLAGS="$ARCH --specs=nosys.specs"
HOST=arm-none-eabi
export CC=arm-none-eabi-gcc AR=arm-none-eabi-ar RANLIB=arm-none-eabi-ranlib

# same versions as docker/base/Dockerfile
mkdir -p "$LIBS"
fetch() {  # fetch <dir> <url> <tag or commit>
    [ -d "$LIBS/$1" ] && return 0
    git init -q "$LIBS/$1"
    git -C "$LIBS/$1" fetch -q --depth 1 "$2" "$3"
    git -C "$LIBS/$1" -c advice.detachedHead=false checkout -q FETCH_HEAD
}
fetch wolfssl  https://github.com/wolfSSL/wolfssl.git  v5.9.4-stable
fetch wolfcert https://github.com/wolfSSL/wolfcert.git 8b3b5bf053cb70208f8c880ce0de2fc9721a21bf
if [ ! -d "$LIBS/wolfip" ]; then
    fetch wolfip https://github.com/wolfSSL/wolfip.git v1.1.0
    for p in "$ROOT"/device/common/wolfip/patches/*.patch; do
        git -C "$LIBS/wolfip" apply "$p"
    done
fi

if [ ! -f "$SDK/lib/libwolfssl.a" ]; then
    cd "$LIBS/wolfssl"
    [ -x configure ] || ./autogen.sh >/dev/null 2>&1
    ./configure --host=$HOST --prefix="$SDK" --enable-static --disable-shared \
        --enable-singlethreaded --disable-filesystem --disable-examples \
        --disable-crypttests --disable-benchmark \
        --enable-tls13 --disable-tlsv12 --disable-oldtls \
        --enable-ecc --disable-rsa --disable-dh --enable-sha384 --enable-sha512 \
        --enable-hkdf --enable-aesgcm --enable-sni \
        --disable-mlkem --disable-chacha --disable-poly1305 --disable-sha3 \
        --enable-sp=smallec256 --enable-sp-math --disable-sp-math-all --disable-sp-asm \
        --enable-lowresource --enable-smallstack \
        --enable-certgen --enable-certreq --enable-certext --enable-keygen \
        --enable-pkcs7 --enable-base64encode --enable-cryptocb \
        --disable-asm --disable-armasm \
        CFLAGS="$CFLAGS" LDFLAGS="$LDFLAGS" \
        CPPFLAGS="-DWOLFSSL_ALT_NAMES -DWOLFSSL_CERT_NAME_ALL -DWOLFSSL_PUBLIC_ASN \
                  -DWOLFSSL_PUBLIC_MP -DWOLFSSL_CUSTOM_OID -DHAVE_OID_ENCODING \
                  -DHAVE_OID_DECODING -DWOLFSSL_NO_SERVER -DNO_SESSION_CACHE \
                  -DNO_PKCS7_STREAM -DWOLFSSL_USER_IO -DWOLFSSL_NO_SOCK -DNO_WRITEV \
                  -DNO_DEV_RANDOM -DCUSTOM_RAND_GENERATE_SEED=o4d_rand_seed \
                  -DWOLFSSL_NO_FENCE -DWOLFSSL_NO_GETPID -include $HERE/ns/o4d_rand.h" \
        >/dev/null
    make -j8 >/dev/null && make install >/dev/null
    echo "[sdk] wolfSSL: $(wc -c < "$SDK/lib/libwolfssl.a") bytes"
fi

# configure's link tests need the application's entropy hook: a stub
STUB=$ROOT/build/mcxn/stub
if [ ! -f "$STUB/libo4dstub.a" ]; then
    mkdir -p "$STUB"
    printf 'int o4d_rand_seed(unsigned char* o, unsigned int n) { (void)o; (void)n; return -1; }\n' > "$STUB/stub.c"
    $CC $ARCH -c -o "$STUB/stub.o" "$STUB/stub.c" && $AR rcs "$STUB/libo4dstub.a" "$STUB/stub.o"
fi

if [ ! -f "$SDK/lib/libwolfcert.a" ]; then
    cd "$LIBS/wolfcert"
    [ -x configure ] || ./autogen.sh >/dev/null 2>&1
    PKG_CONFIG_PATH="$SDK/lib/pkgconfig" ./configure --host=$HOST --prefix="$SDK" \
        --with-wolfssl="$SDK" --enable-static --disable-shared \
        --enable-est --disable-scep --disable-server --disable-cli \
        --disable-builtin-transport --disable-tests --disable-examples \
        CFLAGS="$CFLAGS" LDFLAGS="$LDFLAGS -L$STUB" LIBS=-lo4dstub \
        CPPFLAGS="-include $HERE/ns/o4d_rand.h" >/dev/null
    make -j8 >/dev/null && make install >/dev/null
    echo "[sdk] wolfCert: $(wc -c < "$SDK/lib/libwolfcert.a") bytes"
fi
