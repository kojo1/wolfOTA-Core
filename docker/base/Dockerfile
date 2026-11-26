# wolfOTA-Core base image: toolchain and the device SDK for the non-secure
# side (/opt/o4d-sdk: wolfSSL + wolfCert, static).
#
# The secure side is not built from this SDK: it is compiled from wolfBoot's
# own sources (lib/wolfssl, lib/wolfPSA, lib/wolfCOSE) in the firmware image,
# with wolfBoot's crypto configuration, as on hardware.
FROM debian:trixie-slim

ARG WOLFSSL_REF=v5.9.4-stable
ARG WOLFCERT_REF=8b3b5bf053cb70208f8c880ce0de2fc9721a21bf

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential autoconf automake libtool pkg-config git ca-certificates \
        cmake xxd python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# ---- device SDK (/opt/o4d-sdk): what the non-secure side links ----
# wolfSSL: TLS 1.3 client, ECC P-256, SHA-2, AES-GCM, CSR generation with
# custom extensions (the attestation bundle), PKCS#7 (EST responses),
# CryptoCb (the TLS / CSR key lives in the secure side's PSA Crypto).
ARG SDK=/opt/o4d-sdk
RUN git clone --depth 1 --branch ${WOLFSSL_REF} https://github.com/wolfSSL/wolfssl.git && cd wolfssl \
    && ./autogen.sh \
    && ./configure --prefix=${SDK} --enable-static --disable-shared \
        --enable-singlethreaded --disable-examples \
        --disable-crypttests --disable-benchmark \
        --enable-tls13 --disable-oldtls \
        --enable-ecc --disable-rsa --disable-dh --enable-sha384 --enable-sha512 \
        --enable-hkdf --enable-aesgcm --enable-sni \
        --disable-mlkem --disable-chacha --disable-poly1305 --disable-sha3 \
        --enable-certgen --enable-certreq --enable-certext --enable-keygen \
        --enable-pkcs7 --enable-base64encode --enable-cryptocb \
        CFLAGS="-Os -ffunction-sections -fdata-sections" \
        CPPFLAGS="-DWOLFSSL_ALT_NAMES -DWOLFSSL_CERT_NAME_ALL -DWOLFSSL_PUBLIC_ASN \
                  -DWOLFSSL_PUBLIC_MP -DWOLFSSL_CUSTOM_OID -DHAVE_OID_ENCODING \
                  -DHAVE_OID_DECODING -DNO_SESSION_CACHE" \
    && make -j"$(nproc)" && make install && cd .. && rm -rf wolfssl

# wolfCert: EST client only, with its built-in socket transport (the sim
# connects with plain sockets)
RUN mkdir wolfcert && cd wolfcert && git init -q \
    && git fetch -q --depth 1 https://github.com/wolfSSL/wolfcert.git ${WOLFCERT_REF} \
    && git checkout -q FETCH_HEAD \
    && ./autogen.sh \
    && PKG_CONFIG_PATH=${SDK}/lib/pkgconfig ./configure --prefix=${SDK} \
        --with-wolfssl=${SDK} --enable-static --disable-shared \
        --enable-est --disable-scep --disable-server --disable-cli \
        --disable-tests --disable-examples \
        CFLAGS="-Os -ffunction-sections -fdata-sections" \
    && make -j"$(nproc)" && make install && cd .. && rm -rf wolfcert

WORKDIR /
