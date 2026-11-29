/* wolfOTA-Core secure world (sim and hardware): wolfBoot's wolfCrypt
 * configuration (include/user_settings.h with WOLFCRYPT_TZ_PSA), plus what
 * the DICE layer 0 needs on top: X.509 generation with the TCG DICE TcbInfo
 * extension and HKDF. */
#include_next <user_settings.h>

#ifndef WOLFOTA_CORE_SEC_SETTINGS
#define WOLFOTA_CORE_SEC_SETTINGS
#undef  NO_ASN
#undef  NO_CERTS
#undef  WOLFSSL_NO_ASN
#define WOLFSSL_ASN_TEMPLATE
#define WOLFSSL_CERT_GEN
#define WOLFSSL_CERT_EXT
#define WOLFSSL_CUSTOM_OID
#define HAVE_OID_ENCODING
#define HAVE_HKDF
#define WOLFSSL_PUBLIC_MP
/* WOLFSSL_CERT_GEN forces WOLFSSL_DER_TO_PEM (settings.h), which needs base64 */
#undef  NO_CODING
#define WOLFSSL_BASE64_ENCODE
/* certificates without a clock: fixed validity (sec_dice.c set_validity) */
#define WOLFSSL_ALT_NAMES
#endif
