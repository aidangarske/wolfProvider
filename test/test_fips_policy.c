/* test_fips_policy.c
 *
 * Copyright (C) 2006-2026 wolfSSL Inc.
 *
 * This file is part of wolfProvider.
 *
 * wolfProvider is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfProvider is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with wolfProvider. If not, see <http://www.gnu.org/licenses/>.
 */

#include "unit.h"
#include <stdarg.h>
#include <openssl/decoder.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/proverr.h>
#include <openssl/tls1.h>

#include <wolfprovider/internal.h>

#if defined(HAVE_FIPS) && FIPS_VERSION_GE(7,0)

static void test_fips_v7_fill(unsigned char* buf, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        buf[i] = (unsigned char)(i + 1);
    }
}

/* What an operation returned, for an output that was filled with 0xAA. */
enum {
    FIPS_V7_REFUSED,
    FIPS_V7_DONE,
    FIPS_V7_BAD_OUTPUT
};

/* The output is bad when a refused operation leaves its result, or when any
 * operation writes past the length that it was given. */
static int test_fips_v7_result(int ret, const unsigned char* out, size_t len,
    size_t size)
{
    int res = (ret == 1) ? FIPS_V7_DONE : FIPS_V7_REFUSED;
    int bad = 0;
    size_t i;

    for (i = 0; (ret != 1) && (i < len); i++) {
        bad |= (out[i] != out[0]) || ((out[i] != 0x00) && (out[i] != 0xAA));
    }
    for (i = len; i < size; i++) {
        bad |= (out[i] != 0xAA);
    }

    return bad ? FIPS_V7_BAD_OUTPUT : res;
}

#ifdef WP_HAVE_PBE
static int test_fips_v7_pbkdf2(size_t saltLen, uint64_t iterations,
    size_t outLen, int* cleared)
{
    EVP_KDF* kdf = EVP_KDF_fetch(wpLibCtx, "PBKDF2", "provider=wolfprov");
    EVP_KDF_CTX* ctx = NULL;
    OSSL_PARAM params[5];
    char digest[] = "SHA256";
    unsigned char password[16], salt[16], out[33];
    int res = -1;

    test_fips_v7_fill(password, sizeof(password));
    test_fips_v7_fill(salt, sizeof(salt));
    if (kdf != NULL) {
        ctx = EVP_KDF_CTX_new(kdf);
    }
    if (ctx != NULL) {
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
            digest, 0);
        params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD,
            password, sizeof(password));
        params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
            salt, saltLen);
        params[3] = OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_ITER,
            &iterations);
        params[4] = OSSL_PARAM_construct_end();
        if (EVP_KDF_CTX_set_params(ctx, params) == 1) {
            memset(out, 0xAA, sizeof(out));
            res = EVP_KDF_derive(ctx, out, outLen, NULL);
            res = test_fips_v7_result(res, out, outLen, sizeof(out));
            if (cleared != NULL) {
                *cleared = (out[0] == 0);
            }
        }
    }

    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return res;
}
#endif

#ifdef WC_HAVE_FIPS_INDICATOR

/* Operations a FIPS v7 module completes but reports as not approved. */
enum {
    FIPS_V7_GCM_ENCRYPT,
    FIPS_V7_GCM_DECRYPT,
    FIPS_V7_GMAC,
    FIPS_V7_HKDF_EXPAND,
    FIPS_V7_TLS13_KDF_EXPAND,
    FIPS_V7_PBKDF2,
    FIPS_V7_ECDH
};

typedef struct FipsV7Row {
    const char* name;
    size_t refused;
    size_t approved;
    int op;
} FipsV7Row;

#ifdef WP_HAVE_AESGCM
/* Returns 1 when wolfProvider completed the operation and 0 when it refused
 * it. Returns -1 for anything else, such as a failed setup or wrong output. */
static int test_fips_v7_aes_gcm(int enc, size_t ivLen)
{
    EVP_CIPHER* oCipher = EVP_CIPHER_fetch(osslLibCtx, "AES-256-GCM", NULL);
    EVP_CIPHER* wCipher = EVP_CIPHER_fetch(wpLibCtx, "AES-256-GCM",
        "provider=wolfprov");
    EVP_CIPHER_CTX* oCtx = EVP_CIPHER_CTX_new();
    EVP_CIPHER_CTX* wCtx = EVP_CIPHER_CTX_new();
    unsigned char key[32], iv[12], msg[16], ct[16], tag[16], out[32];
    int len = 0, fin = 0, res = -1;

    test_fips_v7_fill(key, sizeof(key));
    test_fips_v7_fill(iv, sizeof(iv));
    test_fips_v7_fill(msg, sizeof(msg));
    if ((oCipher != NULL) && (wCipher != NULL) && (oCtx != NULL) &&
            (wCtx != NULL) &&
            (EVP_EncryptInit_ex2(oCtx, oCipher, NULL, NULL, NULL) == 1) &&
            (EVP_CIPHER_CTX_ctrl(oCtx, EVP_CTRL_AEAD_SET_IVLEN, (int)ivLen,
                NULL) == 1) &&
            (EVP_EncryptInit_ex2(oCtx, NULL, key, iv, NULL) == 1) &&
            (EVP_EncryptUpdate(oCtx, ct, &len, msg, sizeof(msg)) == 1) &&
            (EVP_EncryptFinal_ex(oCtx, ct + len, &fin) == 1) &&
            (EVP_CIPHER_CTX_ctrl(oCtx, EVP_CTRL_AEAD_GET_TAG, sizeof(tag),
                tag) == 1) &&
            (EVP_CipherInit_ex2(wCtx, wCipher, NULL, NULL, enc, NULL) == 1) &&
            (EVP_CIPHER_CTX_ctrl(wCtx, EVP_CTRL_AEAD_SET_IVLEN, (int)ivLen,
                NULL) == 1) &&
            (enc || (EVP_CIPHER_CTX_ctrl(wCtx, EVP_CTRL_AEAD_SET_TAG,
                sizeof(tag), tag) == 1))) {
        res = (EVP_CipherInit_ex2(wCtx, NULL, key, iv, enc, NULL) == 1) &&
            (EVP_CipherUpdate(wCtx, out, &len, enc ? msg : ct,
                sizeof(msg)) == 1) &&
            (EVP_CipherFinal_ex(wCtx, out + len, &fin) == 1);
        if ((res == 1) && (memcmp(out, enc ? ct : msg, sizeof(msg)) != 0)) {
            res = -1;
        }
    }

    EVP_CIPHER_CTX_free(wCtx);
    EVP_CIPHER_CTX_free(oCtx);
    EVP_CIPHER_free(wCipher);
    EVP_CIPHER_free(oCipher);
    return res;
}
#endif

#ifdef WP_HAVE_GMAC
static int test_fips_v7_gmac(size_t ivLen)
{
    EVP_MAC* mac = EVP_MAC_fetch(wpLibCtx, "GMAC", "provider=wolfprov");
    EVP_MAC_CTX* ctx = NULL;
    OSSL_PARAM params[3];
    char cipher[] = "AES-256-GCM";
    unsigned char key[32], iv[12], msg[16], tag[17];
    size_t tagLen = 0;
    int res = -1;

    test_fips_v7_fill(key, sizeof(key));
    test_fips_v7_fill(iv, sizeof(iv));
    test_fips_v7_fill(msg, sizeof(msg));
    if (mac != NULL) {
        ctx = EVP_MAC_CTX_new(mac);
    }
    if (ctx != NULL) {
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER,
            cipher, 0);
        params[1] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_IV, iv,
            ivLen);
        params[2] = OSSL_PARAM_construct_end();
        if ((EVP_MAC_init(ctx, key, sizeof(key), params) == 1) &&
                (EVP_MAC_update(ctx, msg, sizeof(msg)) == 1)) {
            memset(tag, 0xAA, sizeof(tag));
            res = EVP_MAC_final(ctx, tag, &tagLen, sizeof(tag) - 1);
            res = test_fips_v7_result(res, tag, sizeof(tag) - 1, sizeof(tag));
        }
    }

    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return res;
}
#endif

#ifdef WP_HAVE_HKDF
/* Expand only. TLS13-KDF takes a prefix, label and data in place of info. */
static int test_fips_v7_hkdf_expand(int tls13, size_t keyLen)
{
    EVP_KDF* kdf = EVP_KDF_fetch(wpLibCtx, tls13 ? "TLS13-KDF" : "HKDF",
        "provider=wolfprov");
    EVP_KDF_CTX* ctx = NULL;
    OSSL_PARAM params[7];
    size_t n = 0;
    char mode[] = "EXPAND_ONLY";
    char digest[] = "SHA256";
    unsigned char prefix[] = "tls13 ";
    unsigned char label[] = "derived";
    unsigned char key[32], data[32], out[33];
    int res = -1;

    test_fips_v7_fill(key, sizeof(key));
    test_fips_v7_fill(data, sizeof(data));
    if (kdf != NULL) {
        ctx = EVP_KDF_CTX_new(kdf);
    }
    if (ctx != NULL) {
        params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MODE,
            mode, 0);
        params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
            digest, 0);
        params[n++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
            key, keyLen);
        if (tls13) {
            params[n++] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_PREFIX, prefix, sizeof(prefix) - 1);
            params[n++] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_LABEL, label, sizeof(label) - 1);
            params[n++] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_DATA, data, sizeof(data));
        }
        else {
            params[n++] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_INFO, data, sizeof(data));
        }
        params[n] = OSSL_PARAM_construct_end();
        if (EVP_KDF_CTX_set_params(ctx, params) == 1) {
            memset(out, 0xAA, sizeof(out));
            res = EVP_KDF_derive(ctx, out, sizeof(out) - 1, NULL);
            res = test_fips_v7_result(res, out, sizeof(out) - 1, sizeof(out));
        }
    }

    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return res;
}
#endif

#if defined(WP_HAVE_ECDH) && defined(WP_HAVE_EC_P256) && defined(HAVE_X963_KDF)
#define TEST_FIPS_V7_ECDH_X963
/* Only the derive is judged: the KDF settings must be taken first. */
static int test_fips_v7_ecdh(int x963)
{
    EVP_PKEY* key = EVP_PKEY_Q_keygen(wpLibCtx, NULL, "EC", "P-256");
    EVP_PKEY* peer = EVP_PKEY_Q_keygen(wpLibCtx, NULL, "EC", "P-256");
    EVP_PKEY_CTX* ctx = NULL;
    unsigned char out[33];
    size_t outLen = sizeof(out) - 1;
    int res = -1;

    if ((key != NULL) && (peer != NULL)) {
        ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, key, NULL);
    }
    if ((ctx != NULL) && (EVP_PKEY_derive_init(ctx) == 1) &&
            (EVP_PKEY_derive_set_peer(ctx, peer) == 1) &&
            (!x963 || ((EVP_PKEY_CTX_set_ecdh_kdf_type(ctx,
                EVP_PKEY_ECDH_KDF_X9_63) == 1) &&
            (EVP_PKEY_CTX_set_ecdh_kdf_md(ctx, EVP_sha256()) == 1) &&
            (EVP_PKEY_CTX_set_ecdh_kdf_outlen(ctx,
                (int)sizeof(out) - 1) == 1)))) {
        memset(out, 0xAA, sizeof(out));
        res = EVP_PKEY_derive(ctx, out, &outLen);
        res = test_fips_v7_result(res, out, sizeof(out) - 1, sizeof(out));
    }

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(key);
    return res;
}
#endif

static int test_fips_v7_run(int op, size_t arg)
{
    int res = -1;

    switch (op) {
#ifdef WP_HAVE_AESGCM
        case FIPS_V7_GCM_ENCRYPT:
            res = test_fips_v7_aes_gcm(1, arg);
            break;
        case FIPS_V7_GCM_DECRYPT:
            res = test_fips_v7_aes_gcm(0, arg);
            break;
#endif
#ifdef WP_HAVE_GMAC
        case FIPS_V7_GMAC:
            res = test_fips_v7_gmac(arg);
            break;
#endif
#ifdef WP_HAVE_HKDF
        case FIPS_V7_HKDF_EXPAND:
            res = test_fips_v7_hkdf_expand(0, arg);
            break;
        case FIPS_V7_TLS13_KDF_EXPAND:
            res = test_fips_v7_hkdf_expand(1, arg);
            break;
#endif
#ifdef WP_HAVE_PBE
        case FIPS_V7_PBKDF2:
            res = test_fips_v7_pbkdf2(arg, 1000, 32, NULL);
            break;
#endif
#ifdef TEST_FIPS_V7_ECDH_X963
        case FIPS_V7_ECDH:
            res = test_fips_v7_ecdh((int)arg);
            break;
#endif
        default:
            break;
    }

    return res;
}

/* The approved form is refused as well. */
#define FIPS_V7_NO_FORM     ((size_t)-1)

/* Each row must work with the second value. The module completes the first one
 * as not approved, which is a failure unless WP_ALLOW_NON_FIPS is defined. */
int test_fips_v7_rejections(void* data)
{
    static const FipsV7Row rows[] = {
#ifdef WP_HAVE_AESGCM
        { "AES-GCM encryption with a 64-bit IV", 8, 12, FIPS_V7_GCM_ENCRYPT },
        { "AES-GCM decryption with a 64-bit IV", 8, 12, FIPS_V7_GCM_DECRYPT },
#endif
#ifdef WP_HAVE_GMAC
        { "GMAC with a 64-bit IV", 8, 12, FIPS_V7_GMAC },
#endif
#ifdef WP_HAVE_HKDF
    #ifdef WP_ALLOW_NON_FIPS
        { "HKDF expand with a 104-bit key", 13, 14, FIPS_V7_HKDF_EXPAND },
    #else
        { "HKDF expand with a 104-bit key", 13, FIPS_V7_NO_FORM,
          FIPS_V7_HKDF_EXPAND },
    #endif
        { "TLS13-KDF expand with a 104-bit key", 13, 14,
          FIPS_V7_TLS13_KDF_EXPAND },
#endif
#ifdef WP_HAVE_PBE
        { "PBKDF2 with a 120-bit salt", 15, 16, FIPS_V7_PBKDF2 },
#endif
#ifdef TEST_FIPS_V7_ECDH_X963
        { "ECDH with the X9.63 KDF", 1, 0, FIPS_V7_ECDH },
#endif
        { NULL, 0, 0, 0 }
    };
#ifdef WP_ALLOW_NON_FIPS
    const int lifted = 1;
#else
    const int lifted = 0;
#endif
    size_t i;
    int res, err = 0;

    (void)data;
    for (i = 0; rows[i].name != NULL; i++) {
        if ((rows[i].approved != FIPS_V7_NO_FORM) &&
                (test_fips_v7_run(rows[i].op, rows[i].approved) != 1)) {
            PRINT_ERR_MSG("FIPS v7 approved form failed for: %s",
                rows[i].name);
            err = 1;
        }
        ERR_clear_error();
        res = test_fips_v7_run(rows[i].op, rows[i].refused);
        printf("FIPS policy: flag: %s: %s\n", rows[i].name,
            (res == 1) ? "works" : "refused");
        if ((rows[i].approved == FIPS_V7_NO_FORM) ? (res > 0) :
                (res != lifted)) {
            PRINT_ERR_MSG("FIPS v7 policy is wrong for %s: %d", rows[i].name,
                res);
            err = 1;
        }
        if ((res != 1) && (!test_fips_v7_not_supported())) {
            PRINT_ERR_MSG("No wolfProvider reason for refusing %s",
                rows[i].name);
            err = 1;
        }
        ERR_clear_error();
    }

    return err;
}

#endif /* WC_HAVE_FIPS_INDICATOR */
#ifdef WP_HAVE_PBE
/* wolfProvider owns the iteration floor, so WP_ALLOW_NON_FIPS lifts it. */
int test_fips_v7_pbkdf2_iterations(void* data)
{
    int res, err = 0;
#ifdef WP_ALLOW_NON_FIPS
    const int low = 1;
#else
    const int low = 0;
#endif

    (void)data;

    if (test_fips_v7_pbkdf2(16, 1000, 32, NULL) != 1) {
        PRINT_ERR_MSG("PBKDF2 with 1000 iterations failed");
        err = 1;
    }
    ERR_clear_error();
    res = test_fips_v7_pbkdf2(16, 999, 32, NULL);
    printf("FIPS policy: flag: PBKDF2 with 999 iterations: %s\n",
        (res == 1) ? "works" : "refused");
    if (res != low) {
        PRINT_ERR_MSG("PBKDF2 with 999 iterations did not give %d", low);
        err = 1;
    }
    if ((res != 1) && (!test_fips_v7_not_supported())) {
        PRINT_ERR_MSG("No wolfProvider reason for refusing 999 iterations");
        err = 1;
    }
    ERR_clear_error();

    return err;
}
#endif

#if defined(WP_HAVE_RSA) && defined(WP_HAVE_PKCS8_ENC)
/* Encrypt a key with OpenSSL and import it with wolfProvider. Returns 1 when
 * it imports, 0 when it is refused for the given reason and -1 otherwise. */
static int test_fips_v7_epki_import(EVP_PKEY* key, PKCS8_PRIV_KEY_INFO* p8,
    int saltLen, int iterations, int reason)
{
    static const char pass[] = "wolfprov-test-pass";
    unsigned char salt[16];
    unsigned char* der = NULL;
    const unsigned char* p = NULL;
    EVP_CIPHER* cipher = EVP_CIPHER_fetch(osslLibCtx, "AES-256-CBC", NULL);
    X509_ALGOR* alg = NULL;
    X509_SIG* epki = NULL;
    OSSL_DECODER_CTX* ctx = NULL;
    EVP_PKEY* decoded = NULL;
    unsigned long code;
    size_t len = 0;
    int derLen = 0;
    int seen = 0;
    int res = -1;

    test_fips_v7_fill(salt, sizeof(salt));
    if (cipher != NULL) {
        alg = PKCS5_pbe2_set_iv_ex(cipher, iterations, salt, saltLen, NULL,
            NID_hmacWithSHA256, osslLibCtx);
    }
    if (alg != NULL) {
        epki = PKCS8_set0_pbe_ex(pass, (int)(sizeof(pass) - 1), p8, alg,
            osslLibCtx, NULL);
        if (epki == NULL) {
            X509_ALGOR_free(alg);
        }
    }
    if (epki != NULL) {
        derLen = i2d_X509_SIG(epki, &der);
    }
    if (derLen > 0) {
        ctx = OSSL_DECODER_CTX_new_for_pkey(&decoded, "DER", NULL, "RSA",
            EVP_PKEY_KEYPAIR, wpLibCtx, "provider=wolfprov");
    }
    if ((ctx != NULL) && (OSSL_DECODER_CTX_set_passphrase(ctx,
            (const unsigned char*)pass, sizeof(pass) - 1) == 1)) {
        ERR_clear_error();
        p = der;
        len = (size_t)derLen;
        if (OSSL_DECODER_from_data(ctx, &p, &len) == 1) {
            if ((decoded != NULL) && (EVP_PKEY_eq(key, decoded) == 1)) {
                res = 1;
            }
        }
        else {
            while ((code = ERR_get_error()) != 0) {
                seen |= (ERR_GET_LIB(code) == ERR_LIB_PROV) &&
                    (ERR_GET_REASON(code) == reason);
            }
            if ((decoded == NULL) && seen) {
                res = 0;
            }
        }
    }
    ERR_clear_error();
    OSSL_DECODER_CTX_free(ctx);
    EVP_PKEY_free(decoded);
    OPENSSL_free(der);
    X509_SIG_free(epki);
    EVP_CIPHER_free(cipher);

    return res;
}

/* wolfCrypt decrypts these keys, so the refusal is wolfProvider's own and
 * WP_ALLOW_NON_FIPS lifts it. */
int test_fips_v7_key_import_pbkdf2(void* data)
{
    static const struct {
        int saltLen;
        int iterations;
        int reason;
    } rows[] = {
        { 16, 1000, 0 },
        { 16, 2048, 0 },
        {  8, 2048, PROV_R_INVALID_SALT_LENGTH },
        { 15, 2048, PROV_R_INVALID_SALT_LENGTH },
        { 16,  999, PROV_R_INVALID_ITERATION_COUNT },
        {  8,  999, PROV_R_INVALID_SALT_LENGTH }
    };
#ifdef WP_ALLOW_NON_FIPS
    const int lifted = 1;
#else
    const int lifted = 0;
#endif
    BIO* input = BIO_new_file(CERTS_DIR "/server-key.pem", "r");
    EVP_PKEY* key = NULL;
    PKCS8_PRIV_KEY_INFO* p8 = NULL;
    size_t i;
    int expected;
    int res;
    int err;

    (void)data;

    if (input != NULL) {
        key = PEM_read_bio_PrivateKey_ex(input, NULL, NULL, NULL, osslLibCtx,
            NULL);
    }
    if (key != NULL) {
        p8 = EVP_PKEY2PKCS8(key);
    }
    err = (p8 == NULL);
    for (i = 0; (!err) && (i < (sizeof(rows) / sizeof(rows[0]))); i++) {
        expected = lifted || (rows[i].reason == 0);
        res = test_fips_v7_epki_import(key, p8, rows[i].saltLen,
            rows[i].iterations, rows[i].reason);
        printf("FIPS policy: %s: Encrypted key, %d-byte salt, %d iterations: "
            "%s\n", (rows[i].reason == 0) ? "approved" : "flag",
            rows[i].saltLen, rows[i].iterations,
            (res == 1) ? "works" : "refused");
        if (res != expected) {
            PRINT_ERR_MSG("Key with a %d byte salt and %d iterations gave %d, "
                "expected %d", rows[i].saltLen, rows[i].iterations, res,
                expected);
            err = 1;
        }
    }
    PKCS8_PRIV_KEY_INFO_free(p8);
    EVP_PKEY_free(key);
    BIO_free(input);

    return err;
}
#endif

#endif /* HAVE_FIPS >= 7.0 */

#ifdef WP_FIPS_DENY_LEGACY

/* Run first: a successful fetch must not leave errors from other algorithms
 * being constructed, and denial methods must survive NO_MD5/NO_DES3 builds. */
int test_fips_legacy_algorithms(void* data)
{
    static const char* digests[] = {
        "MD5", "SSL3-MD5", "1.2.840.113549.2.5", "MD5-SHA1"
    };
    static const char* ciphers[] = {
        "DES-EDE3-CBC", "DES3", "1.2.840.113549.3.7"
    };
    EVP_MD* md;
    EVP_CIPHER* cipher;
    unsigned char out[EVP_MAX_MD_SIZE], key[24], iv[8] = {0};
    unsigned int outLen;
    size_t i;
    int enc, err = 0;

    (void)data;
    ERR_clear_error();
    md = EVP_MD_fetch(wpLibCtx, "SHA256", "provider=wolfprov");
    if ((md == NULL) || (ERR_peek_error() != 0)) {
        PRINT_ERR_MSG("FIPS digest discovery left an error");
        err = 1;
    }
    EVP_MD_free(md);
#ifdef WP_HAVE_AESCBC
    cipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-CBC", "provider=wolfprov");
    if ((cipher == NULL) || (ERR_peek_error() != 0)) {
        PRINT_ERR_MSG("FIPS cipher discovery left an error");
        err = 1;
    }
    EVP_CIPHER_free(cipher);
#endif

    for (i = 0; !err && (i < sizeof(digests) / sizeof(digests[0])); i++) {
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        md = EVP_MD_fetch(wpLibCtx, digests[i], "provider=wolfprov");
        if ((ctx == NULL) || (md == NULL) || (ERR_peek_error() != 0) ||
            (EVP_MD_get0_provider(md) != wpProv) ||
            (EVP_MD_get_block_size(md) != 64) ||
            (EVP_MD_get_size(md) != ((i == 3) ? 36 : 16)) ||
            (EVP_MD_gettable_params(md) == NULL)) {
            PRINT_ERR_MSG("Invalid denial metadata: %s", digests[i]);
            err = 1;
        }
        if (!err && ((EVP_DigestInit_ex2(ctx, md, NULL) != 0) ||
                (ERR_peek_error() == 0))) {
            PRINT_ERR_MSG("FIPS digest initialization was not rejected: %s",
                digests[i]);
            err = 1;
        }
        ERR_clear_error();
        if (!err && ((EVP_Digest("abc", 3, out, &outLen, md, NULL) != 0) ||
                (ERR_peek_error() == 0))) {
            PRINT_ERR_MSG("FIPS digest operation was not rejected: %s",
                digests[i]);
            err = 1;
        }
        ERR_clear_error();
        EVP_MD_CTX_free(ctx);
        EVP_MD_free(md);
    }

    for (i = 0; i < sizeof(key); i++) {
        key[i] = (unsigned char)(i + 1);
    }
    for (i = 0; !err && (i < sizeof(ciphers) / sizeof(ciphers[0])); i++) {
        cipher = EVP_CIPHER_fetch(wpLibCtx, ciphers[i], "provider=wolfprov");
        if ((cipher == NULL) || (ERR_peek_error() != 0) ||
            (EVP_CIPHER_get0_provider(cipher) != wpProv) ||
            (EVP_CIPHER_get_key_length(cipher) != 24) ||
            (EVP_CIPHER_get_iv_length(cipher) != 8) ||
            (EVP_CIPHER_get_block_size(cipher) != 8) ||
            (EVP_CIPHER_gettable_params(cipher) == NULL)) {
            PRINT_ERR_MSG("Invalid denial metadata: %s", ciphers[i]);
            err = 1;
        }
        for (enc = 0; !err && (enc <= 1); enc++) {
            EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
            if ((ctx == NULL) ||
                (EVP_CipherInit_ex2(ctx, cipher, key, iv, enc, NULL) != 0) ||
                (ERR_peek_error() == 0)) {
                PRINT_ERR_MSG("FIPS cipher initialization was not rejected: %s",
                    ciphers[i]);
                err = 1;
            }
            ERR_clear_error();
            EVP_CIPHER_CTX_free(ctx);
        }
        EVP_CIPHER_free(cipher);
    }
    ERR_clear_error();
    return err;
}

#if defined(WP_HAVE_HKDF) || defined(WP_HAVE_PBE) || defined(WP_HAVE_TLS1_PRF)
/* These KDFs call wolfCrypt directly after resolving a digest name. A denial
 * method's successful fetch must never enable the underlying MD5 operation. */
static int test_fips_kdf_digest(const char* name, const char* deniedDigest)
{
    EVP_KDF* kdf = EVP_KDF_fetch(wpLibCtx, name, "provider=wolfprov");
    const char* digests[] = { "SHA256", NULL };
    char properties[] = "provider=wolfprov";
    unsigned char key[64] = {0}, salt[16] = {0}, out[32];
    uint64_t iterations = 1000;
    int i, err = 0;

    digests[1] = deniedDigest;
    if ((kdf == NULL) || (EVP_KDF_get0_provider(kdf) != wpProv)) {
        PRINT_ERR_MSG("Failed to fetch FIPS KDF: %s", name);
        err = 1;
    }
    for (i = 0; !err && (i < 2); i++) {
        EVP_KDF_CTX* ctx = EVP_KDF_CTX_new(kdf);
        OSSL_PARAM params[6];
        size_t n = 0;
        params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
            (char*)digests[i], 0);
        params[n++] = OSSL_PARAM_construct_utf8_string(
            OSSL_KDF_PARAM_PROPERTIES, properties, 0);
        if (strcmp(name, "PBKDF2") == 0) {
            params[n++] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_PASSWORD, key, sizeof(key));
            params[n++] = OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_ITER,
                &iterations);
        }
        else {
            params[n++] = OSSL_PARAM_construct_octet_string(
                (strcmp(name, "TLS1-PRF") == 0) ? OSSL_KDF_PARAM_SECRET :
                OSSL_KDF_PARAM_KEY, key, sizeof(key));
        }
        params[n++] = OSSL_PARAM_construct_octet_string(
            (strcmp(name, "TLS1-PRF") == 0) ? OSSL_KDF_PARAM_SEED :
            OSSL_KDF_PARAM_SALT, salt, sizeof(salt));
        params[n] = OSSL_PARAM_construct_end();
        ERR_clear_error();
        if ((ctx == NULL) ||
            (EVP_KDF_derive(ctx, out, sizeof(out), params) != (i == 0)) ||
            ((i == 1) && (ERR_peek_error() == 0))) {
            PRINT_ERR_MSG("Incorrect FIPS KDF policy: %s / %s", name,
                digests[i]);
            err = 1;
        }
        ERR_clear_error();
        EVP_KDF_CTX_free(ctx);
    }
    EVP_KDF_free(kdf);
    return err;
}
#endif

int test_fips_legacy_kdfs(void* data)
{
    int err = 0;
    (void)data;
#if defined(WP_HAVE_HKDF) && !defined(TEST_FIPS_V7_REFUSED)
    err = test_fips_kdf_digest("HKDF", "MD5");
#endif
#ifdef WP_HAVE_PBE
    if (!err) {
        err = test_fips_kdf_digest("PBKDF2", "MD5");
    }
#endif
#ifdef WP_HAVE_TLS1_PRF
    if (!err) {
        err = test_fips_kdf_digest("TLS1-PRF", "MD5-SHA1");
    }
#endif
    return err;
}

/* Use real encrypted keys to exercise the cipher, PRF and PEM restrictions. */
int test_fips_legacy_key_decrypt(void* data)
{
    int err = 0;
#ifdef WP_HAVE_RSA
    static const struct {
        const char* cipher;
        int pbe, prf, allowed, traditional;
    } cases[] = {
        { "AES-128-CBC", -1, NID_hmacWithSHA256, 1, 0 },
        { "AES-192-CBC", -1, NID_hmacWithSHA256, 1, 0 },
        { "AES-256-CBC", -1, NID_hmacWithSHA256, 1, 0 },
        /* SHA1 is the default PBKDF2 PRF and is omitted from the DER. */
        { "AES-256-CBC", -1, NID_hmacWithSHA1, 1, 0 },
#ifndef OPENSSL_NO_MD5
        { "AES-256-CBC", -1, NID_hmacWithMD5, 0, 0 },
        { "AES-256-CBC", -1, NID_undef, 0, 1 },
#endif
#ifndef OPENSSL_NO_DES
        { "DES-EDE3-CBC", -1, NID_hmacWithSHA256, 0, 0 },
        { "DES-EDE3-CBC", NID_pbe_WithSHA1And3_Key_TripleDES_CBC,
            NID_undef, 0, 0 },
#endif
    };
    BIO* input = BIO_new_file(CERTS_DIR "/server-key.pem", "r");
    EVP_PKEY* key = NULL;
    PKCS8_PRIV_KEY_INFO* p8 = NULL;
    const char* pass = "wolfprov-test-pass";
    unsigned char salt[16] = {0};
    int scheme, format;

    if (input != NULL) {
        key = PEM_read_bio_PrivateKey_ex(input, NULL, NULL, NULL,
            osslLibCtx, NULL);
    }
    if (key != NULL) {
        p8 = EVP_PKEY2PKCS8(key);
    }
    err = (p8 == NULL);
    for (scheme = 0; !err &&
            (scheme < (int)(sizeof(cases) / sizeof(cases[0]))); scheme++) {
        EVP_CIPHER* cipher = EVP_CIPHER_fetch(osslLibCtx,
            cases[scheme].cipher, NULL);
        X509_SIG* epki = NULL;
#ifndef WP_HAVE_PKCS8_ENC
        /* Keep rejection coverage when this build cannot import AES keys. */
        if (cases[scheme].allowed) {
            EVP_CIPHER_free(cipher);
            continue;
        }
#endif
        err = (cipher == NULL);
        if (!err && !cases[scheme].traditional) {
            if (cases[scheme].pbe == -1) {
                X509_ALGOR* alg = PKCS5_pbe2_set_iv_ex(cipher, 2048, salt,
                    sizeof(salt), NULL, cases[scheme].prf, osslLibCtx);
                if (alg != NULL) {
                    epki = PKCS8_set0_pbe_ex(pass, (int)XSTRLEN(pass), p8,
                        alg, osslLibCtx, NULL);
                    if (epki == NULL) {
                        X509_ALGOR_free(alg);
                    }
                }
            }
            else {
                epki = PKCS8_encrypt_ex(cases[scheme].pbe, cipher,
                    pass, (int)XSTRLEN(pass), salt, sizeof(salt), 2048, p8,
                    osslLibCtx, NULL);
            }
            err = (epki == NULL);
        }
        for (format = cases[scheme].traditional; !err && (format < 2);
                format++) {
            BIO* encoded = BIO_new(BIO_s_mem());
            EVP_PKEY* decoded = NULL;
            OSSL_DECODER_CTX* ctx = NULL;
            char* bytes = NULL;
            unsigned long code;
            int rc = 0, denied = 0;

            if (encoded != NULL) {
                if (cases[scheme].traditional) {
                    /* This writer has no libctx argument. Create the legacy
                     * fixture with OpenSSL, even under a global FIPS config. */
                    OSSL_LIB_CTX* saved = OSSL_LIB_CTX_set0_default(osslLibCtx);
                    if (saved != NULL) {
                        rc = PEM_write_bio_PrivateKey_traditional(encoded, key,
                            cipher, (const unsigned char*)pass,
                            (int)XSTRLEN(pass), NULL, NULL);
                        OSSL_LIB_CTX_set0_default(saved);
                    }
                }
                else {
                    rc = (format == 0) ? i2d_PKCS8_bio(encoded, epki) :
                        PEM_write_bio_PKCS8(encoded, epki);
                }
            }
            err = (rc != 1);
            if (!err) {
                ctx = OSSL_DECODER_CTX_new_for_pkey(&decoded,
                    (format == 0) ? "DER" : "PEM", NULL, "RSA",
                    EVP_PKEY_KEYPAIR, wpLibCtx, "provider=wolfprov");
                err = (ctx == NULL) ||
                    (OSSL_DECODER_CTX_set_passphrase(ctx,
                        (const unsigned char*)pass, XSTRLEN(pass)) != 1);
            }
            ERR_clear_error();
            if (!err) {
                size_t len = (size_t)BIO_get_mem_data(encoded, &bytes);
                const unsigned char* p = (const unsigned char*)bytes;
                rc = OSSL_DECODER_from_data(ctx, &p, &len);
                while ((code = ERR_get_error()) != 0) {
                    denied |= (ERR_GET_LIB(code) == ERR_LIB_PROV) &&
                        (ERR_GET_REASON(code) == PROV_R_NOT_SUPPORTED);
                }
                /* Some bundles lack AES-192 PKCS#8 support. The policy must
                 * allow it; verify the key when the decoder supports it. */
                if (cases[scheme].allowed && (rc == 0) &&
                        (strcmp(cases[scheme].cipher, "AES-192-CBC") == 0)) {
                    err = denied || (decoded != NULL);
                }
                else if (cases[scheme].allowed) {
                    err = (rc != 1) || (decoded == NULL) ||
                        (EVP_PKEY_eq(key, decoded) != 1);
                }
                else {
                    err = (rc != 0) || (decoded != NULL) || !denied;
                }
            }
            if (err) {
                PRINT_ERR_MSG("Incorrect FIPS encrypted-key policy: %d / %d",
                    scheme, format);
            }
            OSSL_DECODER_CTX_free(ctx);
            EVP_PKEY_free(decoded);
            BIO_free(encoded);
        }
        X509_SIG_free(epki);
        EVP_CIPHER_free(cipher);
    }
    PKCS8_PRIV_KEY_INFO_free(p8);
    EVP_PKEY_free(key);
    BIO_free(input);
#endif
    (void)data;
    ERR_clear_error();
    return err;
}

#endif /* WP_FIPS_DENY_LEGACY */

#if defined(HAVE_FIPS) && FIPS_VERSION_GE(7,0)

/* What the module or wolfProvider does with a use. */
#define TEST_V7_REFUSED     0
#define TEST_V7_APPROVED    1
/* Refused, and the module may refuse it with WP_ALLOW_NON_FIPS as well. */
#define TEST_V7_MODULE      2
/* Not in this wolfSSL build, so WP_ALLOW_NON_FIPS cannot bring it back. */
#define TEST_V7_ABSENT      3

#if defined(WP_FIPS_DENY_LEGACY) || defined(WP_HAVE_MD5)
    #define TEST_V7_MD5     TEST_V7_REFUSED
#else
    #define TEST_V7_MD5     TEST_V7_ABSENT
#endif
#if defined(WP_FIPS_DENY_LEGACY) || defined(WP_HAVE_DES3CBC)
    #define TEST_V7_DES3    TEST_V7_REFUSED
#else
    #define TEST_V7_DES3    TEST_V7_ABSENT
#endif
#if defined(WP_FIPS_DENY_LEGACY) || defined(WP_HAVE_MD5_SHA1)
    #define TEST_V7_MD5_SHA1    TEST_V7_REFUSED
    #define TEST_V7_TLS1_0      TEST_V7_MODULE
#else
    #define TEST_V7_MD5_SHA1    TEST_V7_ABSENT
    #define TEST_V7_TLS1_0      TEST_V7_ABSENT
#endif
#if defined(WP_FIPS_DENY_LEGACY) || defined(WP_HAVE_DH)
    #define TEST_V7_DH      TEST_V7_REFUSED
#else
    #define TEST_V7_DH      TEST_V7_ABSENT
#endif
#if defined(WP_FIPS_DENY_LEGACY) || defined(WP_HAVE_X25519)
    #define TEST_V7_X25519  TEST_V7_MODULE
#else
    #define TEST_V7_X25519  TEST_V7_ABSENT
#endif
#if defined(WP_FIPS_DENY_LEGACY) || defined(WP_HAVE_X448)
    #define TEST_V7_X448    TEST_V7_MODULE
#else
    #define TEST_V7_X448    TEST_V7_ABSENT
#endif

/* Who gave the reason for a refusal. The highest one queued counts. */
enum {
    TEST_V7_NO_REASON,
    TEST_V7_NOT_OFFERED,
    TEST_V7_BAD_ARGUMENT,
    TEST_V7_WOLFCRYPT,
    TEST_V7_WOLFPROV,
    TEST_V7_BROKEN
};

/* Find the reason in the errors queued since the last clear. */
static int test_fips_v7_reason(void)
{
    const char* data = NULL;
    unsigned long code;
    int flags = 0, found, reason = TEST_V7_NO_REASON;

    while ((code = ERR_get_error_all(NULL, NULL, NULL, &data, &flags)) != 0) {
        int why = ERR_GET_REASON(code);
        int text = (ERR_GET_LIB(code) == ERR_LIB_PROV) &&
            (flags & ERR_TXT_STRING);
        int module = text && (strncmp(data, "wolfCrypt", 9) == 0);

        found = TEST_V7_NO_REASON;
        if (module) {
            found = (why == PROV_R_NOT_SUPPORTED) ? TEST_V7_WOLFCRYPT :
                ((why == ERR_R_PASSED_INVALID_ARGUMENT) ?
                 TEST_V7_BAD_ARGUMENT : TEST_V7_BROKEN);
        }
        else if ((ERR_GET_LIB(code) == ERR_LIB_PROV) &&
                (why == PROV_R_NOT_SUPPORTED)) {
            /* A refusal by policy names FIPS. */
            found = (text && (strstr(data, "FIPS") != NULL)) ?
                TEST_V7_WOLFPROV : TEST_V7_BROKEN;
        }
        else if (why == ERR_R_UNSUPPORTED) {
            found = TEST_V7_NOT_OFFERED;
        }
        if (found > reason) {
            reason = found;
        }
    }

    return reason;
}

/* Returns 1 when the errors queued since the last clear name a refusal by
 * wolfProvider. */
int test_fips_v7_not_supported(void)
{
    return test_fips_v7_reason() == TEST_V7_WOLFPROV;
}

/* Judge a use and report it for scripts/test-non-fips-flag.sh. With the flag
 * off, a refusal must give a reason. With it on, wolfCrypt may give none, as
 * for a failed verify, but wolfProvider must not be what refused. */
static int test_fips_v7_report(int done, int reason, int expected,
    const char* name)
{
    static const char* const kinds[] = { "flag", "approved", "module", "flag" };
    int err;

#ifdef WP_ALLOW_NON_FIPS
    err = (expected == TEST_V7_ABSENT) ? done :
        ((!done) && ((expected != TEST_V7_MODULE) ||
         (reason == TEST_V7_WOLFPROV) || (reason == TEST_V7_NOT_OFFERED)));
#else
    err = done != (expected == TEST_V7_APPROVED);
    if ((!done) && (reason == TEST_V7_NO_REASON)) {
        PRINT_ERR_MSG("No reason was given for refusing %s", name);
        err = 1;
    }
#endif
    err |= (reason == TEST_V7_BROKEN) ||
        ((reason == TEST_V7_BAD_ARGUMENT) && (expected != TEST_V7_MODULE));
    printf("FIPS policy: %s: %s: %s\n", kinds[expected], name,
        done ? "works" : ((expected == TEST_V7_ABSENT) ? "absent" : "refused"));
    if (err) {
        PRINT_ERR_MSG("FIPS v7 policy is wrong for %s: done=%d", name, done);
    }

    return err;
}

/* As above, for a use that wolfProvider offers and then refuses. */
static int test_fips_v7_use(int done, int expected, const char* fmt, ...)
{
    int reason = test_fips_v7_reason();
    char name[80];
    va_list args;
    int err;

    va_start(args, fmt);
    vsnprintf(name, sizeof(name), fmt, args);
    va_end(args);
    err = test_fips_v7_report(done, reason, expected, name);
#ifndef WP_ALLOW_NON_FIPS
    if ((!done) && (reason == TEST_V7_NOT_OFFERED)) {
        PRINT_ERR_MSG("wolfProvider does not offer %s", name);
        err = 1;
    }
#endif

    return err;
}

#ifdef WP_ALLOW_NON_FIPS
static int test_fips_v7_kdf_derive(OSSL_LIB_CTX* libCtx, const char* name,
    unsigned char* out, size_t outLen)
{
    EVP_KDF* kdf = EVP_KDF_fetch(libCtx, name, NULL);
    EVP_KDF_CTX* ctx = EVP_KDF_CTX_new(kdf);
    unsigned char in[16];
    char cipher[] = "AES-128-CBC", digest[] = "SHA256", mac[] = "HMAC";
    unsigned int iterations = 1000;
    int id = 1, done;
    OSSL_PARAM params[11];
    OSSL_PARAM* p = params;

    test_fips_v7_fill(in, sizeof(in));
    /* A cipher would make KBKDF use CMAC. */
    if (strcmp(name, "KRB5KDF") == 0) {
        *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_CIPHER, cipher,
            0);
    }
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_MAC, mac, 0);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, in, 16);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, in, 16);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, in, 16);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, in, 16);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_CONSTANT, in, 5);
    *p++ = OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &iterations);
    *p++ = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_PKCS12_ID, &id);
    *p = OSSL_PARAM_construct_end();
    done = (ctx != NULL) && (EVP_KDF_derive(ctx, out, outLen, params) == 1);

    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return done;
}
#endif

static int test_fips_v7_kdf_services(void)
{
#ifdef WP_ALLOW_NON_FIPS
    unsigned char out[16], check[16];
#endif
    static const char* const names[] = {
#ifdef WP_HAVE_KBKDF
        "KBKDF",
#endif
#ifdef WP_HAVE_KRB5KDF
        "KRB5KDF",
#endif
#ifdef WP_HAVE_PBE
        "PKCS12KDF",
#endif
#ifdef WP_HAVE_HKDF
        "HKDF",
#endif
        NULL
    };
    EVP_KDF* kdf;
    EVP_KDF_CTX* ctx;
    size_t i;
    int done, err = 0;

    for (i = 0; names[i] != NULL; i++) {
        kdf = EVP_KDF_fetch(wpLibCtx, names[i], "provider=wolfprov");
        if (kdf == NULL) {
            PRINT_ERR_MSG("FIPS v7 build does not claim: %s", names[i]);
            err = 1;
        }
        else {
            ERR_clear_error();
            ctx = EVP_KDF_CTX_new(kdf);
            done = (ctx != NULL);
        #ifdef WP_ALLOW_NON_FIPS
            done = done && test_fips_v7_kdf_derive(wpLibCtx, names[i], out,
                    sizeof(out)) &&
                test_fips_v7_kdf_derive(osslLibCtx, names[i], check,
                    sizeof(check)) &&
                (memcmp(out, check, sizeof(out)) == 0);
        #endif
            err |= test_fips_v7_use(done, TEST_V7_REFUSED, "%s", names[i]);
            EVP_KDF_CTX_free(ctx);
        }
        EVP_KDF_free(kdf);
    }

    return err;
}

#ifdef WP_HAVE_AESCTS
/* A caller that ignores the failed init must be refused at every later step. */
static int test_fips_v7_cts_services(void)
{
    static const char* const names[] = {
        "AES-128-CBC-CTS", "AES-192-CBC-CTS", "AES-256-CBC-CTS"
    };
    EVP_CIPHER* cipher;
    EVP_CIPHER_CTX* ctx;
    unsigned char key[32], iv[16], in[32], out[48];
    size_t i;
    int enc, len, err = 0;

    test_fips_v7_fill(key, sizeof(key));
    test_fips_v7_fill(iv, sizeof(iv));
    test_fips_v7_fill(in, sizeof(in));
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        cipher = EVP_CIPHER_fetch(wpLibCtx, names[i], "provider=wolfprov");
        if (cipher == NULL) {
            PRINT_ERR_MSG("FIPS v7 build does not claim: %s", names[i]);
            err = 1;
        }
        for (enc = 0; (cipher != NULL) && (enc <= 1); enc++) {
            ctx = EVP_CIPHER_CTX_new();
            ERR_clear_error();
            if (ctx == NULL) {
                PRINT_ERR_MSG("Failed to create a cipher context");
                err = 1;
            }
            else {
                err |= test_fips_v7_use(EVP_CipherInit_ex2(ctx, cipher, key,
                    iv, enc, NULL) == 1, TEST_V7_REFUSED, "%s init, enc=%d",
                    names[i], enc);
                err |= test_fips_v7_use(EVP_CipherUpdate(ctx, out, &len, in,
                    (int)sizeof(in)) == 1, TEST_V7_REFUSED,
                    "%s update, enc=%d", names[i], enc);
                err |= test_fips_v7_use(EVP_CipherFinal_ex(ctx, out,
                    &len) == 1, TEST_V7_REFUSED, "%s final, enc=%d", names[i],
                    enc);
            }
            EVP_CIPHER_CTX_free(ctx);
        }
        EVP_CIPHER_free(cipher);
    }

    return err;
}
#endif

#ifdef WP_HAVE_RSA
static int test_fips_v7_rsa_paddings(void)
{
    static const struct {
        int pad;
        int expected;
    } pads[] = {
        { RSA_PKCS1_PADDING, TEST_V7_APPROVED },
        { RSA_NO_PADDING, TEST_V7_REFUSED },
        { RSA_X931_PADDING, TEST_V7_REFUSED }
    };
    EVP_PKEY* key = EVP_PKEY_Q_keygen(wpLibCtx, NULL, "RSA", (size_t)2048);
    EVP_PKEY_CTX* ctx;
    size_t i;
    int op, ok, err = (key == NULL);

    for (op = 0; !err && (op < 3); op++) {
        for (i = 0; i < sizeof(pads) / sizeof(pads[0]); i++) {
            ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, key,
                "provider=wolfprov");
            if (op == 0) {
                ok = EVP_PKEY_sign_init(ctx);
            }
            else if (op == 1) {
                ok = EVP_PKEY_verify_init(ctx);
            }
            else {
                ok = EVP_PKEY_verify_recover_init(ctx);
            }
            ERR_clear_error();
            if (ok != 1) {
                PRINT_ERR_MSG("Failed to start RSA signature operation %d", op);
                err = 1;
            }
            err |= test_fips_v7_use(EVP_PKEY_CTX_set_rsa_padding(ctx,
                pads[i].pad) > 0, pads[i].expected,
                "RSA signature padding %d, operation %d", pads[i].pad, op);
            EVP_PKEY_CTX_free(ctx);
        }
    }

    EVP_PKEY_free(key);
    return err;
}
#endif

#ifndef WP_ALLOW_NON_FIPS
static int test_fips_v7_tls_group(const OSSL_PARAM params[], void* arg)
{
    const OSSL_PARAM* p = OSSL_PARAM_locate_const(params,
        OSSL_CAPABILITY_TLS_GROUP_NAME);
    const char* name = NULL;

    (void)arg;
    return (p != NULL) && OSSL_PARAM_get_utf8_string_ptr(p, &name) &&
        (strcmp(name, "x448") != 0) && (strncmp(name, "ffdhe", 5) != 0) &&
        (strcmp(name, "secp224r1") != 0) && (strcmp(name, "P-224") != 0);
}
#endif

/* The module has none of these services. DH and X448 are not offered, so TLS
 * does not choose them; the rest are claimed and refused. */
int test_fips_v7_services(void* data)
{
#ifndef WP_ALLOW_NON_FIPS
    static const char* const absent[] = { "DH", "DHX", "X448" };
    EVP_KEYMGMT* keymgmt;
    size_t i;
#endif
    int err;

    (void)data;
    err = test_fips_v7_kdf_services();
#ifdef WP_HAVE_AESCTS
    err |= test_fips_v7_cts_services();
#endif
#ifdef WP_HAVE_RSA
    err |= test_fips_v7_rsa_paddings();
#endif
#ifndef WP_ALLOW_NON_FIPS
    for (i = 0; i < sizeof(absent) / sizeof(absent[0]); i++) {
        keymgmt = EVP_KEYMGMT_fetch(wpLibCtx, absent[i], "provider=wolfprov");
        if (keymgmt != NULL) {
            PRINT_ERR_MSG("FIPS v7 build offers: %s", absent[i]);
            err = 1;
        }
        EVP_KEYMGMT_free(keymgmt);
    }
    if (OSSL_PROVIDER_get_capabilities(wpProv, "TLS-GROUP",
            test_fips_v7_tls_group, NULL) != 1) {
        PRINT_ERR_MSG("FIPS v7 build advertises a refused TLS group");
        err = 1;
    }
#endif
    ERR_clear_error();

    return err;
}

#if defined(WP_HAVE_AESGCM) || defined(WP_HAVE_AESCCM) || defined(WP_HAVE_GMAC)
static int test_fips_v7_iv_lens(void)
{
    static const struct {
        const char* name;
        int ivLen;
        int expected;
    } rows[] = {
#ifdef WP_HAVE_AESGCM
        { "AES-256-GCM", 12, TEST_V7_APPROVED },
        { "AES-256-GCM", 13, TEST_V7_REFUSED },
        { "AES-256-GCM", 14, TEST_V7_REFUSED },
        { "AES-256-GCM", 15, TEST_V7_REFUSED },
        { "AES-256-GCM", 16, TEST_V7_APPROVED },
#endif
#ifdef WP_HAVE_AESCCM
        { "AES-256-CCM", 7, TEST_V7_APPROVED },
        { "AES-256-CCM", 12, TEST_V7_APPROVED },
        { "AES-256-CCM", 13, TEST_V7_REFUSED },
#endif
#ifdef WP_HAVE_GMAC
        { "GMAC", 12, TEST_V7_APPROVED },
        { "GMAC", 13, TEST_V7_REFUSED },
        { "GMAC", 14, TEST_V7_REFUSED },
        { "GMAC", 15, TEST_V7_REFUSED },
        { "GMAC", 16, TEST_V7_APPROVED },
#endif
    };
    unsigned char key[32], iv[16], msg[16], out[17], tag[16];
    char gcm[] = "AES-256-GCM";
    OSSL_PARAM params[3];
    size_t i, macLen;
    int len, done, err = 0;

    test_fips_v7_fill(key, sizeof(key));
    test_fips_v7_fill(iv, sizeof(iv));
    test_fips_v7_fill(msg, sizeof(msg));
    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        ERR_clear_error();
        memset(out, 0xAA, sizeof(out));
        if (strcmp(rows[i].name, "GMAC") == 0) {
            EVP_MAC* mac = EVP_MAC_fetch(wpLibCtx, "GMAC", NULL);
            EVP_MAC_CTX* ctx = (mac != NULL) ? EVP_MAC_CTX_new(mac) : NULL;

            params[0] = OSSL_PARAM_construct_utf8_string(
                OSSL_MAC_PARAM_CIPHER, gcm, 0);
            params[1] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_IV,
                iv, (size_t)rows[i].ivLen);
            params[2] = OSSL_PARAM_construct_end();
            done = (ctx != NULL) &&
                (EVP_MAC_init(ctx, key, sizeof(key), params) == 1) &&
                (EVP_MAC_update(ctx, msg, sizeof(msg)) == 1) &&
                (EVP_MAC_final(ctx, out, &macLen, sizeof(out) - 1) == 1);
            EVP_MAC_CTX_free(ctx);
            EVP_MAC_free(mac);
        }
        else {
            EVP_CIPHER* cipher = EVP_CIPHER_fetch(wpLibCtx, rows[i].name,
                NULL);
            EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();

            done = (cipher != NULL) && (ctx != NULL) &&
                (EVP_EncryptInit_ex2(ctx, cipher, NULL, NULL, NULL) == 1) &&
                (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN,
                    rows[i].ivLen, NULL) == 1) &&
                (EVP_EncryptInit_ex2(ctx, NULL, key, iv, NULL) == 1) &&
                (EVP_EncryptUpdate(ctx, out, &len, msg, sizeof(msg)) == 1) &&
                (EVP_EncryptFinal_ex(ctx, out + len, &len) == 1) &&
                (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16,
                    tag) == 1);
            EVP_CIPHER_CTX_free(ctx);
            EVP_CIPHER_free(cipher);
        }
        if (test_fips_v7_result(done, out, sizeof(out) - 1, sizeof(out)) ==
                FIPS_V7_BAD_OUTPUT) {
            PRINT_ERR_MSG("%s left its output", rows[i].name);
            err = 1;
        }
        err |= test_fips_v7_use(done, rows[i].expected, "%s with a %d-byte IV",
            rows[i].name, rows[i].ivLen);
    }

    return err;
}
#endif

#if defined(WP_HAVE_RSA) || defined(WP_HAVE_ED448) || \
    (defined(WP_HAVE_ECDSA) && defined(WP_HAVE_EC_P256))
/* wolfProvider rounds the size of an RSA key up to whole bytes. */
static int test_fips_v7_key_bits(EVP_PKEY* key)
{
    BIGNUM* n = NULL;
    int bits = EVP_PKEY_get_bits(key);

    if (EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_RSA_N, &n) == 1) {
        bits = BN_num_bits(n);
    }
    BN_free(n);

    return bits;
}

/* Verify an OpenSSL signature with wolfProvider, then sign with it. */
static int test_fips_v7_sig(EVP_PKEY* key, const char* md, int pad,
    const char* mgf1, int verify, int sign)
{
    static const unsigned char msg[] = "FIPS v7 signature";
    enum { OSSL_SIGN, WP_VERIFY, WP_SIGN };
    const char* name = (md != NULL) ? md : "Ed448";
    int bits = test_fips_v7_key_bits(key);
    unsigned char sig[600];
    size_t sigLen = 0;
    EVP_MD_CTX* ctx;
    EVP_PKEY_CTX* pctx;
    int op, ok, err = 0;

    for (op = OSSL_SIGN; op <= WP_SIGN; op++) {
        if ((op == WP_VERIFY) && err) {
            continue;
        }
        ctx = EVP_MD_CTX_new();
        pctx = NULL;
        ERR_clear_error();
        if (ctx == NULL) {
            ok = 0;
        }
        else if (op == WP_VERIFY) {
            ok = EVP_DigestVerifyInit_ex(ctx, &pctx, md, wpLibCtx, NULL, key,
                NULL) == 1;
        }
        else {
            sigLen = sizeof(sig);
            ok = EVP_DigestSignInit_ex(ctx, &pctx, md,
                (op == WP_SIGN) ? wpLibCtx : osslLibCtx, NULL, key, NULL) == 1;
        }
        if (ok && (pad != 0)) {
            ok = EVP_PKEY_CTX_set_rsa_padding(pctx, pad) == 1;
        }
        if (ok && (pad == RSA_PKCS1_PSS_PADDING)) {
            ok = EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx,
                (op == WP_SIGN) ? RSA_PSS_SALTLEN_DIGEST : 20) == 1;
        }
        if (ok && (mgf1 != NULL)) {
            ok = EVP_PKEY_CTX_set_rsa_mgf1_md_name(pctx, mgf1, NULL) == 1;
        }
        if (ok && (op == WP_VERIFY)) {
            ok = EVP_DigestVerify(ctx, sig, sigLen, msg, sizeof(msg)) == 1;
        }
        else if (ok) {
            ok = EVP_DigestSign(ctx, sig, &sigLen, msg, sizeof(msg)) == 1;
        }
        if (op != OSSL_SIGN) {
            err |= test_fips_v7_use(ok, (op == WP_VERIFY) ? verify : sign,
                "%s %s, %d-bit key, padding %d%s%s", name,
                (op == WP_VERIFY) ? "verify" : "sign", bits,
                pad, (mgf1 != NULL) ? ", MGF1 " : "",
                (mgf1 != NULL) ? mgf1 : "");
        }
        else if (!ok) {
            PRINT_ERR_MSG("OpenSSL failed to sign with %s", name);
            err = 1;
        }
        EVP_MD_CTX_free(ctx);
    }

    return err;
}
#endif

#ifdef WP_HAVE_RSA
static int test_fips_v7_rsa_reference(EVP_PKEY* key, int pad,
    const unsigned char* in, size_t inLen, unsigned char* enc, size_t encLen)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(osslLibCtx, key, NULL);
    int ok = (EVP_PKEY_encrypt_init(ctx) == 1) &&
        (EVP_PKEY_CTX_set_rsa_padding(ctx, pad) == 1) &&
        (EVP_PKEY_encrypt(ctx, enc, &encLen, in, inLen) == 1);

    EVP_PKEY_CTX_free(ctx);

    return ok;
}

static int test_fips_v7_rsa_crypt(EVP_PKEY* key, int bits)
{
    /* RSASVE below uses the ciphertext of the last one. */
    static const int pads[] = {
        RSA_PKCS1_PADDING, RSA_PKCS1_OAEP_PADDING, RSA_PKCS1_WITH_TLS_PADDING,
        RSA_NO_PADDING
    };
    unsigned char in[512], out[512], enc[512];
    unsigned char secret[512];
    size_t i, inLen, outLen, secretLen, sz = ((size_t)bits + 7) / 8;
    unsigned int tlsVersion = TLS1_2_VERSION;
    OSSL_PARAM params[2];
    EVP_PKEY_CTX* ctx;
    int dir, done, err = 0;
    int refused = ((bits >= 2048) && ((bits % 1024) == 0)) ? TEST_V7_REFUSED :
        TEST_V7_MODULE;

    params[0] = OSSL_PARAM_construct_uint(
        OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION, &tlsVersion);
    params[1] = OSSL_PARAM_construct_end();
    /* The TLS version starts a premaster secret and is below the modulus. */
    memset(in, 0x5a, sizeof(in));
    in[0] = TLS1_2_VERSION_MAJOR;
    in[1] = TLS1_2_VERSION_MINOR;
    for (i = 0; i < sizeof(pads) / sizeof(pads[0]); i++) {
        inLen = (pads[i] == RSA_NO_PADDING) ? sz : 48;
        if (!test_fips_v7_rsa_reference(key,
                (pads[i] == RSA_PKCS1_WITH_TLS_PADDING) ? RSA_PKCS1_PADDING :
                pads[i], in, inLen, enc, sizeof(enc))) {
            PRINT_ERR_MSG("OpenSSL failed to encrypt with a %d-bit RSA key",
                bits);
            return 1;
        }
        for (dir = 0; dir < 2; dir++) {
            ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, key, NULL);
            outLen = sizeof(out);
            ERR_clear_error();
            if (dir == 0) {
                done = (EVP_PKEY_encrypt_init(ctx) == 1) &&
                    (EVP_PKEY_CTX_set_rsa_padding(ctx, pads[i]) == 1) &&
                    (EVP_PKEY_encrypt(ctx, out, &outLen, in, inLen) == 1);
            }
            else {
                done = (EVP_PKEY_decrypt_init(ctx) == 1) &&
                    (EVP_PKEY_CTX_set_rsa_padding(ctx, pads[i]) == 1) &&
                    ((pads[i] != RSA_PKCS1_WITH_TLS_PADDING) ||
                     (EVP_PKEY_CTX_set_params(ctx, params) == 1)) &&
                    (EVP_PKEY_decrypt(ctx, out, &outLen, enc, sz) == 1);
                if (done && ((outLen != inLen) ||
                        (memcmp(out, in, inLen) != 0))) {
                    done = 0;
                    /* TLS padding gives a random secret instead of an error. */
                    if (pads[i] != RSA_PKCS1_WITH_TLS_PADDING) {
                        PRINT_ERR_MSG("RSA-%d decrypted to other data", bits);
                        err = 1;
                    }
                }
            }
            err |= test_fips_v7_use(done, ((dir == 1) &&
                (pads[i] == RSA_NO_PADDING) && ((bits == 3072) ||
                (bits == 4096))) ? TEST_V7_APPROVED : refused,
                "RSA-%d %s, padding %d", bits,
                dir ? "decryption" : "encryption", pads[i]);
            EVP_PKEY_CTX_free(ctx);
        }
    }
    for (dir = 0; dir < 2; dir++) {
        ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, key, NULL);
        outLen = sizeof(out);
        secretLen = sizeof(secret);
        ERR_clear_error();
        if (dir == 0) {
            done = (EVP_PKEY_encapsulate_init(ctx, NULL) == 1) &&
                (EVP_PKEY_CTX_set_kem_op(ctx, "RSASVE") == 1) &&
                (EVP_PKEY_encapsulate(ctx, out, &outLen, secret,
                    &secretLen) == 1);
        }
        else {
            done = (EVP_PKEY_decapsulate_init(ctx, NULL) == 1) &&
                (EVP_PKEY_CTX_set_kem_op(ctx, "RSASVE") == 1) &&
                (EVP_PKEY_decapsulate(ctx, secret, &secretLen, enc, sz) == 1);
        }
        err |= test_fips_v7_use(done, refused, "RSASVE %s, %d-bit key",
            dir ? "decapsulation" : "encapsulation", bits);
        EVP_PKEY_CTX_free(ctx);
    }

    return err;
}

static int test_fips_v7_rsa_sigs(EVP_PKEY* key)
{
    static const struct {
        const char* md;
        int expected;
    } rows[] = {
        { "SHA2-256", TEST_V7_APPROVED },
#ifdef WP_HAVE_SHA224
        { "SHA2-224", TEST_V7_APPROVED },
#endif
#ifdef WP_HAVE_SHA384
        { "SHA2-384", TEST_V7_APPROVED },
#endif
#ifdef WP_HAVE_SHA512
        { "SHA2-512", TEST_V7_APPROVED },
#endif
#ifdef WP_HAVE_SHA512_224
        { "SHA2-512/224", TEST_V7_REFUSED },
#endif
#ifdef WP_HAVE_SHA512_256
        { "SHA2-512/256", TEST_V7_REFUSED },
#endif
#ifdef WP_HAVE_SHA3_256
        { "SHA3-256", TEST_V7_REFUSED },
#endif
#ifdef WP_HAVE_SHA1
        { "SHA1", TEST_V7_REFUSED },
#endif
    };
    size_t i;
    int pss, err = 0;

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        err |= test_fips_v7_sig(key, rows[i].md, RSA_PKCS1_PADDING, NULL,
            rows[i].expected, rows[i].expected);
        pss = (rows[i].expected == TEST_V7_REFUSED) ? TEST_V7_MODULE :
            rows[i].expected;
        err |= test_fips_v7_sig(key, rows[i].md, RSA_PKCS1_PSS_PADDING, NULL,
            pss, pss);
    }
#ifdef WP_HAVE_SHA512
    err |= test_fips_v7_sig(key, "SHA2-256", RSA_PKCS1_PSS_PADDING, "SHA2-512",
        TEST_V7_REFUSED, TEST_V7_MODULE);
#endif

    return err;
}

/* Leave the salt length to the provider. */
#define TEST_PSS_SALTLEN_UNSET  -100

static int test_fips_v7_pss_salt(EVP_PKEY* key, OSSL_LIB_CTX* libCtx,
    int saltLen, unsigned char* sig, size_t* sigLen, int verify)
{
    unsigned char digest[32];
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(libCtx, key, NULL);
    int done;

    test_fips_v7_fill(digest, sizeof(digest));
    ERR_clear_error();
    done = ((verify ? EVP_PKEY_verify_init(ctx) :
            EVP_PKEY_sign_init(ctx)) == 1) &&
        (EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PSS_PADDING) == 1) &&
        (EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256()) == 1) &&
        ((saltLen == TEST_PSS_SALTLEN_UNSET) ||
         (EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, saltLen) == 1)) &&
        ((verify ? EVP_PKEY_verify(ctx, sig, *sigLen, digest, sizeof(digest)) :
            EVP_PKEY_sign(ctx, sig, sigLen, digest, sizeof(digest))) == 1);
    EVP_PKEY_CTX_free(ctx);

    return done;
}

static int test_fips_v7_pss_salts(EVP_PKEY* key)
{
    static const struct {
        int saltLen;
        int sign;
        int verify;
    } rows[] = {
        { 0, TEST_V7_REFUSED, TEST_V7_APPROVED },
        { 8, TEST_V7_REFUSED, TEST_V7_APPROVED },
        { 31, TEST_V7_REFUSED, TEST_V7_APPROVED },
        { 32, TEST_V7_APPROVED, TEST_V7_APPROVED },
        { 33, TEST_V7_MODULE, TEST_V7_MODULE },
        { RSA_PSS_SALTLEN_DIGEST, TEST_V7_APPROVED, TEST_V7_APPROVED },
        { TEST_PSS_SALTLEN_UNSET, TEST_V7_APPROVED, TEST_V7_APPROVED },
        { RSA_PSS_SALTLEN_MAX, TEST_V7_MODULE, TEST_V7_MODULE }
    };
    unsigned char sig[512];
    size_t i, sigLen;
    int done, refLen, err = 0;

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        refLen = (rows[i].saltLen == TEST_PSS_SALTLEN_UNSET) ?
            RSA_PSS_SALTLEN_DIGEST : rows[i].saltLen;
        sigLen = sizeof(sig);
        done = test_fips_v7_pss_salt(key, wpLibCtx, rows[i].saltLen, sig,
            &sigLen, 0);
        err |= test_fips_v7_use(done, rows[i].sign,
            "RSA-PSS sign with salt length %d", rows[i].saltLen);
        if (done && !test_fips_v7_pss_salt(key, osslLibCtx, refLen, sig,
                &sigLen, 1)) {
            PRINT_ERR_MSG("The salt does not have the length asked for");
            err = 1;
        }

        sigLen = sizeof(sig);
        if (!test_fips_v7_pss_salt(key, osslLibCtx, refLen, sig, &sigLen, 0)) {
            PRINT_ERR_MSG("OpenSSL failed to sign with this salt length");
            err = 1;
        }
        else {
            done = test_fips_v7_pss_salt(key, wpLibCtx, rows[i].saltLen, sig,
                &sigLen, 1);
            err |= test_fips_v7_use(done, rows[i].verify,
                "RSA-PSS verify with salt length %d", rows[i].saltLen);
        }
    }

    return err;
}

/* With no digest named, only the DigestInfo of an approved hash may be used. */
static int test_fips_v7_rsa_raw(EVP_PKEY* key)
{
    static const struct {
        const char* name;
        unsigned char hdr[19];
        size_t len;
        int expected;
    } rows[] = {
        { "SHA2-256 DigestInfo", { 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60,
          0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04,
          0x20 }, 51, TEST_V7_APPROVED },
#ifdef WP_HAVE_SHA512
        { "SHA2-512 DigestInfo", { 0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60,
          0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04,
          0x40 }, 83, TEST_V7_APPROVED },
#endif
        { "SHA3-256 DigestInfo", { 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60,
          0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x08, 0x05, 0x00, 0x04,
          0x20 }, 51, TEST_V7_REFUSED },
        { "Truncated DigestInfo", { 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60,
          0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04,
          0x20 }, 50, TEST_V7_REFUSED },
        { "Digest alone", { 0x01 }, 32, TEST_V7_REFUSED },
        { "MD5 and SHA-1 digests", { 0x01 }, 36, TEST_V7_REFUSED }
    };
    unsigned char tbs[83], sig[512], out[512];
    size_t i, sigLen, outLen;
    EVP_PKEY_CTX* ctx;
    int op, ok, err = 0;

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        test_fips_v7_fill(tbs, sizeof(tbs));
        memcpy(tbs, rows[i].hdr, sizeof(rows[i].hdr));
        sigLen = sizeof(sig);
        ctx = EVP_PKEY_CTX_new_from_pkey(osslLibCtx, key, NULL);
        if ((EVP_PKEY_sign_init(ctx) != 1) ||
                (EVP_PKEY_sign(ctx, sig, &sigLen, tbs, rows[i].len) != 1)) {
            PRINT_ERR_MSG("OpenSSL failed to sign: %s", rows[i].name);
            err = 1;
            sigLen = 0;
        }
        EVP_PKEY_CTX_free(ctx);
        for (op = 0; op < ((sigLen > 0) ? 3 : 1); op++) {
            ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, key, NULL);
            outLen = sizeof(out);
            ERR_clear_error();
            if (op == 0) {
                ok = (EVP_PKEY_sign_init(ctx) == 1) &&
                    (EVP_PKEY_sign(ctx, out, &outLen, tbs, rows[i].len) == 1);
            }
            else if (op == 1) {
                ok = (EVP_PKEY_verify_init(ctx) == 1) &&
                    (EVP_PKEY_verify(ctx, sig, sigLen, tbs, rows[i].len) == 1);
            }
            else {
                ok = (EVP_PKEY_verify_recover_init(ctx) == 1) &&
                    (EVP_PKEY_verify_recover(ctx, out, &outLen, sig,
                        sigLen) == 1);
            }
            err |= test_fips_v7_use(ok, rows[i].expected,
                "RSA raw %s, operation %d", rows[i].name, op);
            EVP_PKEY_CTX_free(ctx);
        }
    }

    return err;
}

/* A decoded key only records its size in bytes, so its bits are counted. */
static int test_fips_v7_rsa(void)
{
    static const size_t bits[] = { 1024, 2047, 2048, 3070, 3072, 4096 };
    EVP_PKEY* key;
    EVP_PKEY* wpKey;
    unsigned char* der;
    const unsigned char* p;
    size_t i;
    int derLen, expected, err = 0;

    for (i = 0; i < sizeof(bits) / sizeof(bits[0]); i++) {
        der = NULL;
        wpKey = NULL;
        expected = ((bits[i] >= 2048) && ((bits[i] % 1024) == 0)) ?
            TEST_V7_APPROVED : TEST_V7_MODULE;
        /* Generating 4096 bits takes too long here. */
        if (bits[i] < 4096) {
            ERR_clear_error();
            key = EVP_PKEY_Q_keygen(wpLibCtx, NULL, "RSA", bits[i]);
            err |= test_fips_v7_use(key != NULL, expected,
                "RSA-%zu key generation", bits[i]);
            EVP_PKEY_free(key);
        }
        key = EVP_PKEY_Q_keygen(osslLibCtx, NULL, "RSA", bits[i]);
        derLen = (key != NULL) ? i2d_PrivateKey(key, &der) : 0;
        if (derLen > 0) {
            p = der;
            wpKey = d2i_AutoPrivateKey_ex(NULL, &p, derLen, wpLibCtx, NULL);
        }
        PRINT_MSG("RSA with a %zu-bit key", bits[i]);
        if (wpKey == NULL) {
            PRINT_ERR_MSG("Failed to load a %zu-bit RSA key", bits[i]);
            err = 1;
        }
        else {
            err |= test_fips_v7_sig(wpKey, "SHA2-256", RSA_PKCS1_PADDING, NULL,
                expected, expected);
            err |= test_fips_v7_rsa_crypt(wpKey, (int)bits[i]);
            if (bits[i] == 2048) {
                err |= test_fips_v7_rsa_sigs(wpKey);
                err |= test_fips_v7_pss_salts(wpKey);
                err |= test_fips_v7_rsa_raw(wpKey);
            }
        }
        EVP_PKEY_free(wpKey);
        EVP_PKEY_free(key);
        OPENSSL_clear_free(der, (derLen > 0) ? (size_t)derLen : 0);
    }

    return err;
}
#endif

#if defined(WP_HAVE_ECDSA) && defined(WP_HAVE_EC_P256)
#ifdef WC_FIPS_186_5_PLUS
/* No hash is named, so only the length shows that the digest is too short. */
static int test_fips_v7_ecdsa_bare(EVP_PKEY* key)
{
    static const size_t lens[] = {
        WC_MIN_DIGEST_SIZE_FOR_VERIFY - 1, WC_MIN_DIGEST_SIZE_FOR_VERIFY,
        WC_MIN_DIGEST_SIZE_FOR_SIGN - 1, WC_MIN_DIGEST_SIZE_FOR_SIGN
    };
    unsigned char digest[WC_MAX_DIGEST_SIZE], sig[80];
    size_t i, sigLen;
    EVP_PKEY_CTX *ossl, *wp;
    int verify, sign, err = 0;

    test_fips_v7_fill(digest, sizeof(digest));
    ossl = EVP_PKEY_CTX_new_from_pkey(osslLibCtx, key, NULL);
    wp = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, key, "provider=wolfprov");
    for (i = 0; i < sizeof(lens) / sizeof(lens[0]); i++) {
        verify = sign = TEST_V7_APPROVED;
        if (lens[i] < (size_t)WC_MIN_DIGEST_SIZE_FOR_SIGN) {
            sign = TEST_V7_MODULE;
            verify = TEST_V7_REFUSED;
        }
        if (lens[i] < (size_t)WC_MIN_DIGEST_SIZE_FOR_VERIFY) {
            verify = TEST_V7_MODULE;
        }
        sigLen = sizeof(sig);
        if ((EVP_PKEY_sign_init(ossl) != 1) || (EVP_PKEY_sign(ossl, sig,
                &sigLen, digest, lens[i]) != 1)) {
            PRINT_ERR_MSG("OpenSSL failed to sign %zu bytes", lens[i]);
            err = 1;
            continue;
        }
        ERR_clear_error();
        err |= test_fips_v7_use((EVP_PKEY_verify_init(wp) == 1) &&
            (EVP_PKEY_verify(wp, sig, sigLen, digest, lens[i]) == 1),
            verify, "ECDSA verify, %zu-byte digest", lens[i]);
        sigLen = sizeof(sig);
        ERR_clear_error();
        err |= test_fips_v7_use((EVP_PKEY_sign_init(wp) == 1) &&
            (EVP_PKEY_sign(wp, sig, &sigLen, digest, lens[i]) == 1),
            sign, "ECDSA sign, %zu-byte digest", lens[i]);
    }

    EVP_PKEY_CTX_free(wp);
    EVP_PKEY_CTX_free(ossl);
    return err;
}
#endif

static int test_fips_v7_ecdsa(void)
{
    EVP_PKEY* key = EVP_PKEY_Q_keygen(osslLibCtx, NULL, "EC", "P-256");
    int err = (key == NULL);

    if (!err) {
        err |= test_fips_v7_sig(key, "SHA2-256", 0, NULL, TEST_V7_APPROVED,
            TEST_V7_APPROVED);
#ifdef WP_HAVE_SHA3_256
        err |= test_fips_v7_sig(key, "SHA3-256", 0, NULL, TEST_V7_APPROVED,
            TEST_V7_APPROVED);
#endif
#ifdef WP_HAVE_SHA512_224
        err |= test_fips_v7_sig(key, "SHA2-512/224", 0, NULL, TEST_V7_REFUSED,
            TEST_V7_REFUSED);
#endif
#ifdef WP_HAVE_SHA512_256
        err |= test_fips_v7_sig(key, "SHA2-512/256", 0, NULL, TEST_V7_REFUSED,
            TEST_V7_REFUSED);
#endif
#ifdef WP_HAVE_SHA1
        err |= test_fips_v7_sig(key, "SHA1", 0, NULL, TEST_V7_REFUSED,
            TEST_V7_MODULE);
#endif
#ifdef WC_FIPS_186_5_PLUS
        err |= test_fips_v7_ecdsa_bare(key);
#endif
    }

    EVP_PKEY_free(key);
    return err;
}
#endif

#ifdef WP_HAVE_ED448
static int test_fips_v7_ed448(void)
{
    EVP_PKEY* key = EVP_PKEY_Q_keygen(osslLibCtx, NULL, "ED448");
    int err = (key == NULL);

    if (!err) {
        err = test_fips_v7_sig(key, NULL, 0, NULL, TEST_V7_REFUSED,
            TEST_V7_APPROVED);
    }

    EVP_PKEY_free(key);
    return err;
}
#endif

#if defined(WP_HAVE_ECDH) && defined(WP_HAVE_EC_P224) && \
    defined(WP_HAVE_EC_P256)
static int test_fips_v7_ecdh_curves(void)
{
    static const char* const curves[] = { "P-256", "P-224" };
    unsigned char secret[32];
    size_t i, len;
    EVP_PKEY* key;
    EVP_PKEY_CTX* ctx;
    int done, err = 0;

    for (i = 0; i < sizeof(curves) / sizeof(curves[0]); i++) {
        key = EVP_PKEY_Q_keygen(wpLibCtx, NULL, "EC", curves[i]);
        ctx = EVP_PKEY_CTX_new_from_pkey(wpLibCtx, key, NULL);
        len = sizeof(secret);
        ERR_clear_error();
        done = (EVP_PKEY_derive_init(ctx) == 1) &&
            (EVP_PKEY_derive_set_peer(ctx, key) == 1) &&
            (EVP_PKEY_derive(ctx, secret, &len) == 1);
        err |= test_fips_v7_use(done, (i == 0) ? TEST_V7_APPROVED :
            TEST_V7_REFUSED, "ECDH on %s", curves[i]);
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(key);
    }

    return err;
}
#endif

#if defined(WP_HAVE_HKDF) || defined(WP_HAVE_PBE)
static int test_fips_v7_kdf_digests(void)
{
    static const struct {
        const char* kdf;
        const char* md;
        size_t keyLen;
        int expected;
    } rows[] = {
#ifdef WP_HAVE_HKDF
        { "TLS13-KDF", "SHA2-256", 32, TEST_V7_APPROVED },
    #ifdef WP_HAVE_SHA384
        { "TLS13-KDF", "SHA2-384", 48, TEST_V7_APPROVED },
    #endif
    #ifdef WP_HAVE_SHA512
        { "TLS13-KDF", "SHA2-512", 64, TEST_V7_REFUSED },
    #endif
#endif
#ifdef WP_HAVE_PBE
        { "PBKDF2", "SHA2-256", 32, TEST_V7_APPROVED },
    #ifdef WP_HAVE_SHA512
        { "PBKDF2", "SHA2-512", 32, TEST_V7_APPROVED },
    #endif
    #ifdef WP_HAVE_SHA512_224
        { "PBKDF2", "SHA2-512/224", 32, TEST_V7_REFUSED },
    #endif
    #ifdef WP_HAVE_SHA512_256
        { "PBKDF2", "SHA2-512/256", 32, TEST_V7_REFUSED },
    #endif
#endif
    };
    unsigned char key[64], out[33];
    char mode[] = "EXPAND_ONLY", prefix[] = "tls13 ", label[] = "derived";
    uint64_t iter = 1000;
    OSSL_PARAM params[7];
    EVP_KDF* kdf;
    EVP_KDF_CTX* ctx;
#ifdef WP_HAVE_HKDF
    EVP_PKEY_CTX* pctx;
#endif
    size_t i, n;
    int res, err = 0;

    test_fips_v7_fill(key, sizeof(key));
    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        n = 0;
        params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
            (char*)rows[i].md, 0);
        if (strcmp(rows[i].kdf, "PBKDF2") == 0) {
            params[n++] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_PASSWORD, key, rows[i].keyLen);
            params[n++] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_SALT, key, 16);
            params[n++] = OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_ITER,
                &iter);
        }
        else {
            params[n++] = OSSL_PARAM_construct_utf8_string(
                OSSL_KDF_PARAM_MODE, mode, 0);
            params[n++] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_KEY, key, rows[i].keyLen);
            params[n++] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_PREFIX, prefix, sizeof(prefix) - 1);
            params[n++] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_LABEL, label, sizeof(label) - 1);
            params[n++] = OSSL_PARAM_construct_octet_string(
                OSSL_KDF_PARAM_DATA, key, rows[i].keyLen);
        }
        params[n] = OSSL_PARAM_construct_end();
        kdf = EVP_KDF_fetch(wpLibCtx, rows[i].kdf, NULL);
        ctx = EVP_KDF_CTX_new(kdf);
        ERR_clear_error();
        memset(out, 0xAA, sizeof(out));
        res = test_fips_v7_result((ctx != NULL) &&
            (EVP_KDF_derive(ctx, out, sizeof(out) - 1, params) == 1), out,
            sizeof(out) - 1, sizeof(out));
        err |= (res == FIPS_V7_BAD_OUTPUT);
        err |= test_fips_v7_use(res == FIPS_V7_DONE, rows[i].expected,
            "%s with %s", rows[i].kdf, rows[i].md);
        EVP_KDF_CTX_free(ctx);
        EVP_KDF_free(kdf);
    }
#ifdef WP_HAVE_HKDF
    pctx = EVP_PKEY_CTX_new_from_name(wpLibCtx, "HKDF", NULL);
    ERR_clear_error();
    err |= test_fips_v7_use((pctx != NULL) &&
        (EVP_PKEY_derive_init(pctx) == 1), TEST_V7_REFUSED,
        "HKDF through EVP_PKEY");
    EVP_PKEY_CTX_free(pctx);
#endif

    return err;
}
#endif

#ifdef WP_HAVE_CMAC
static int test_fips_v7_cmac_lens(void)
{
    unsigned char key[16], out[16];
    char cipher[] = "AES-128-CBC";
    OSSL_PARAM params[3];
    EVP_MAC* mac = EVP_MAC_fetch(wpLibCtx, "CMAC", NULL);
    EVP_MAC_CTX* ctx;
    size_t size, outLen;
    int done, err = 0;

    if (mac == NULL) {
        PRINT_ERR_MSG("Failed to fetch CMAC");
        return 1;
    }
    test_fips_v7_fill(key, sizeof(key));
    for (size = 1; size <= sizeof(out) + 1; size++) {
        ctx = EVP_MAC_CTX_new(mac);
        outLen = 0;
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER,
            cipher, 0);
        params[1] = OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &size);
        params[2] = OSSL_PARAM_construct_end();
        ERR_clear_error();
        done = (ctx != NULL) &&
            (EVP_MAC_init(ctx, key, sizeof(key), params) == 1) &&
            (EVP_MAC_update(ctx, key, sizeof(key)) == 1) &&
            (EVP_MAC_final(ctx, out, &outLen, sizeof(out)) == 1);
        err |= test_fips_v7_use(done, ((size == 8) || (size == 12) ||
            (size == 16)) ? TEST_V7_APPROVED : TEST_V7_REFUSED,
            "CMAC with a %zu-byte MAC length", size);
        if (done && (outLen != sizeof(out))) {
            PRINT_ERR_MSG("CMAC returned %zu bytes", outLen);
            err = 1;
        }
        EVP_MAC_CTX_free(ctx);
    }

    EVP_MAC_free(mac);
    return err;
}
#endif

#if defined(WP_HAVE_AESXTS) || defined(WP_HAVE_AESCFB)
static int test_fips_v7_block_lens(void)
{
    static const struct {
        const char* name;
        int len;
        int expected;
    } rows[] = {
#ifdef WP_HAVE_AESXTS
        { "AES-128-XTS", 16, TEST_V7_APPROVED },
        { "AES-128-XTS", 17, TEST_V7_REFUSED },
        { "AES-256-XTS", 31, TEST_V7_REFUSED },
        { "AES-256-XTS", 32, TEST_V7_APPROVED },
#endif
#ifdef WP_HAVE_AESCFB
        { "AES-128-CFB", 15, TEST_V7_REFUSED },
        { "AES-128-CFB", 16, TEST_V7_APPROVED },
        { "AES-256-CFB", 17, TEST_V7_REFUSED },
        { "AES-256-CFB", 32, TEST_V7_APPROVED },
#endif
    };
    unsigned char key[64], iv[16], in[32], out[32];
    EVP_CIPHER* cipher;
    EVP_CIPHER_CTX* ctx;
    size_t i;
    int enc, len, done, err = 0;

    test_fips_v7_fill(key, sizeof(key));
    test_fips_v7_fill(iv, sizeof(iv));
    test_fips_v7_fill(in, sizeof(in));
    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        for (enc = 0; enc < 2; enc++) {
            cipher = EVP_CIPHER_fetch(wpLibCtx, rows[i].name, NULL);
            ctx = EVP_CIPHER_CTX_new();
            ERR_clear_error();
            done = (cipher != NULL) && (ctx != NULL) &&
                (EVP_CipherInit_ex2(ctx, cipher, key, iv, enc, NULL) == 1) &&
                (EVP_CipherUpdate(ctx, out, &len, in, rows[i].len) == 1) &&
                (EVP_CipherFinal_ex(ctx, out + len, &len) == 1);
            err |= test_fips_v7_use(done, rows[i].expected,
                "%s %s of %d bytes", rows[i].name,
                enc ? "encryption" : "decryption", rows[i].len);
            EVP_CIPHER_CTX_free(ctx);
            EVP_CIPHER_free(cipher);
        }
    }

    return err;
}
#endif

/* The first call MACs in two updates, the second reuses the key and the third
 * finishes a copied context. */
static int test_fips_v7_hmac_md5(const unsigned char* key, size_t keyLen,
    const char* msg, const unsigned char* expected)
{
    EVP_MAC* mac = EVP_MAC_fetch(wpLibCtx, "HMAC", "provider=wolfprov");
    EVP_MAC_CTX* ctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_CTX* copy = NULL;
    EVP_MAC_CTX* last;
    char md5[] = "MD5";
    OSSL_PARAM params[2];
    unsigned char out[16];
    size_t outLen, msgLen = strlen(msg);
    int i, done = (ctx != NULL);

    /* The second pass drops a message that it has already started. */
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, md5, 0);
    params[1] = OSSL_PARAM_construct_end();
    for (i = 0; done && (i < 3); i++) {
        done = (EVP_MAC_init(ctx, (i == 0) ? key : NULL,
                (i == 0) ? keyLen : 0, (i == 0) ? params : NULL) == 1) &&
            ((i != 1) || ((EVP_MAC_update(ctx, key, 5) == 1) &&
             (EVP_MAC_init(ctx, NULL, 0, NULL) == 1))) &&
            (EVP_MAC_update(ctx, (const unsigned char*)msg, 3) == 1);
        if (done && (i == 2)) {
            copy = EVP_MAC_CTX_dup(ctx);
            done = (copy != NULL);
        }
        last = (i == 2) ? copy : ctx;
        done = done && (EVP_MAC_update(last, (const unsigned char*)msg + 3,
                msgLen - 3) == 1) &&
            (EVP_MAC_final(last, out, &outLen, sizeof(out)) == 1) &&
            (outLen == sizeof(out)) &&
            (memcmp(out, expected, sizeof(out)) == 0);
    }

    EVP_MAC_CTX_free(copy);
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return done;
}

#if defined(WP_ALLOW_NON_FIPS) && defined(WP_HAVE_MD5)
/* An HMAC context must not use a key that was set for another digest. */
static int test_fips_v7_hmac_switch(void)
{
    static const char* const digests[] = { "SHA256", "MD5", "SHA256", "MD5" };
    EVP_MAC* mac = EVP_MAC_fetch(wpLibCtx, "HMAC", "provider=wolfprov");
    EVP_MAC_CTX* ctx = EVP_MAC_CTX_new(mac);
    OSSL_PARAM params[2];
    unsigned char key[32];
    size_t i;
    int err = (ctx == NULL);

    params[1] = OSSL_PARAM_construct_end();
    for (i = 0; (err == 0) && (i < 4); i++) {
        memset(key, (int)i + 1, sizeof(key));
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
            (char*)digests[i], 0);
        if ((i > 0) && (EVP_MAC_init(ctx, NULL, 0, params) == 1)) {
            PRINT_ERR_MSG("HMAC-%s took the key of another digest",
                digests[i]);
            err = 1;
        }
        if (EVP_MAC_init(ctx, key, sizeof(key), params) != 1) {
            PRINT_ERR_MSG("HMAC-%s did not take a new key", digests[i]);
            err = 1;
        }
    }

    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return err;
}
#endif

/* Digest of "abc", and HMAC-MD5 test cases 1, 2 and 6 of RFC 2202. */
static int test_fips_v7_md5(void)
{
    static const unsigned char abc[] = {
        0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0,
        0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1, 0x7f, 0x72
    };
    static const struct {
        unsigned char fill;
        size_t keyLen;
        const char* msg;
        unsigned char mac[16];
    } rows[] = {
        { 0x0b, 16, "Hi There", { 0x92, 0x94, 0x72, 0x7a, 0x36, 0x38, 0xbb,
          0x1c, 0x13, 0xf4, 0x8e, 0xf8, 0x15, 0x8b, 0xfc, 0x9d } },
        { 0, 4, "what do ya want for nothing?", { 0x75, 0x0c, 0x78, 0x3e, 0x6a,
          0xb0, 0xb5, 0x03, 0xea, 0xa8, 0x6e, 0x31, 0x0a, 0x5d, 0xb7, 0x38 } },
        { 0xaa, 80, "Test Using Larger Than Block-Size Key - Hash Key First",
          { 0x6b, 0x1a, 0xb7, 0xfe, 0x4b, 0xd7, 0xbf, 0x8f, 0x0b, 0x62, 0xe6,
          0xce, 0x61, 0xb9, 0xd0, 0xcd } }
    };
    unsigned char key[80], out[EVP_MAX_MD_SIZE];
    unsigned int outLen = 0;
    size_t i;
    EVP_MD* md = EVP_MD_fetch(wpLibCtx, "MD5", "provider=wolfprov");
    int err;

    ERR_clear_error();
    err = test_fips_v7_use((EVP_Digest("abc", 3, out, &outLen, md,
        NULL) == 1) && (outLen == sizeof(abc)) &&
        (memcmp(out, abc, sizeof(abc)) == 0), TEST_V7_MD5, "MD5");
    EVP_MD_free(md);
    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        memset(key, rows[i].fill, sizeof(key));
        if (rows[i].fill == 0) {
            memcpy(key, "Jefe", 4);
        }
        ERR_clear_error();
        err |= test_fips_v7_use(test_fips_v7_hmac_md5(key, rows[i].keyLen,
            rows[i].msg, rows[i].mac), TEST_V7_MD5,
            "HMAC-MD5 with a %zu-byte key", rows[i].keyLen);
    }
#if defined(WP_ALLOW_NON_FIPS) && defined(WP_HAVE_MD5)
    err |= test_fips_v7_hmac_switch();
#endif

    return err;
}

/* wolfProvider encrypts and OpenSSL checks the result. */
static int test_fips_v7_des3(void)
{
    unsigned char key[24], iv[8], in[16], out[32], back[32];
    EVP_CIPHER* cipher = EVP_CIPHER_fetch(wpLibCtx, "DES-EDE3-CBC",
        "provider=wolfprov");
    EVP_CIPHER* check = EVP_CIPHER_fetch(osslLibCtx, "DES-EDE3-CBC", NULL);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int len, fin, backLen, done, err;

    test_fips_v7_fill(key, sizeof(key));
    test_fips_v7_fill(iv, sizeof(iv));
    test_fips_v7_fill(in, sizeof(in));
    ERR_clear_error();
    done = (cipher != NULL) && (ctx != NULL) &&
        (EVP_EncryptInit_ex2(ctx, cipher, key, iv, NULL) == 1) &&
        (EVP_EncryptUpdate(ctx, out, &len, in, sizeof(in)) == 1) &&
        (EVP_EncryptFinal_ex(ctx, out + len, &fin) == 1);
    err = test_fips_v7_use(done, TEST_V7_DES3, "3DES-CBC");
    if (done && ((EVP_CIPHER_CTX_reset(ctx) != 1) ||
            (EVP_DecryptInit_ex2(ctx, check, key, iv, NULL) != 1) ||
            (EVP_DecryptUpdate(ctx, back, &backLen, out, len + fin) != 1) ||
            (EVP_DecryptFinal_ex(ctx, back + backLen, &fin) != 1) ||
            (backLen + fin != (int)sizeof(in)) ||
            (memcmp(back, in, sizeof(in)) != 0))) {
        PRINT_ERR_MSG("OpenSSL decrypted 3DES-CBC to other data");
        err = 1;
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(check);
    EVP_CIPHER_free(cipher);
    return err;
}

static EVP_PKEY* test_fips_v7_keygen(OSSL_LIB_CTX* libCtx, const char* type,
    const char* group)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(libCtx, type, NULL);
    EVP_PKEY* key = NULL;

    if ((ctx != NULL) && (EVP_PKEY_keygen_init(ctx) == 1) &&
            ((group == NULL) ||
             (EVP_PKEY_CTX_set_group_name(ctx, group) == 1)) &&
            (EVP_PKEY_generate(ctx, &key) != 1)) {
        key = NULL;
    }

    EVP_PKEY_CTX_free(ctx);
    return key;
}

static int test_fips_v7_derive(OSSL_LIB_CTX* libCtx, EVP_PKEY* key,
    EVP_PKEY* peer, unsigned char* out, size_t* outLen)
{
    EVP_PKEY_CTX* ctx = (key != NULL) ?
        EVP_PKEY_CTX_new_from_pkey(libCtx, key, NULL) : NULL;
    int done = (ctx != NULL) && (EVP_PKEY_derive_init(ctx) == 1) &&
        (EVP_PKEY_derive_set_peer(ctx, peer) == 1) &&
        (EVP_PKEY_derive(ctx, out, outLen) == 1);

    EVP_PKEY_CTX_free(ctx);
    return done;
}

#ifdef WP_HAVE_AESGCM
/* A fixed IV field with a counter is for TLS 1.2 records only. */
/* A new key starts a new IV sequence. OpenSSL decrypts the record. */
static int test_fips_v7_gcm_rekey(EVP_CIPHER_CTX* ctx, unsigned char* fixed)
{
    unsigned char key[32], rec[48], aad[EVP_AEAD_TLS1_AAD_LEN] = { 0 };
    unsigned char zero[48] = { 0 };
    const size_t dataLen = sizeof(rec) - EVP_GCM_TLS_EXPLICIT_IV_LEN -
        EVP_GCM_TLS_TAG_LEN;
    EVP_CIPHER* cipher = EVP_CIPHER_fetch(osslLibCtx, "AES-256-GCM", NULL);
    EVP_CIPHER_CTX* dec = EVP_CIPHER_CTX_new();
    int len = 0;
    int ok;

    memset(key, 0x3c, sizeof(key));
    memset(rec, 0, sizeof(rec));
    aad[8] = 23;
    aad[9] = 3;
    aad[10] = 3;
    aad[12] = sizeof(rec) - EVP_GCM_TLS_TAG_LEN;
    ok = (cipher != NULL) && (dec != NULL) &&
        (EVP_EncryptInit_ex2(ctx, NULL, key, NULL, NULL) == 1) &&
        (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
            EVP_GCM_TLS_FIXED_IV_LEN, fixed) == 1) &&
        (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_TLS1_AAD, sizeof(aad), aad) ==
            EVP_GCM_TLS_TAG_LEN) &&
        (EVP_CipherUpdate(ctx, rec, &len, rec, sizeof(rec)) == 1) &&
        (len == (int)sizeof(rec));
    aad[12] = sizeof(rec);
    ok = ok &&
        (memcmp(rec + EVP_GCM_TLS_EXPLICIT_IV_LEN, zero, dataLen) != 0) &&
        (EVP_DecryptInit_ex2(dec, cipher, key, NULL, NULL) == 1) &&
        (EVP_CIPHER_CTX_ctrl(dec, EVP_CTRL_GCM_SET_IV_FIXED,
            EVP_GCM_TLS_FIXED_IV_LEN, fixed) == 1) &&
        (EVP_CIPHER_CTX_ctrl(dec, EVP_CTRL_AEAD_TLS1_AAD, sizeof(aad), aad) ==
            EVP_GCM_TLS_TAG_LEN) &&
        (EVP_CipherUpdate(dec, rec, &len, rec, sizeof(rec)) == 1) &&
        (len == (int)dataLen) &&
        (memcmp(rec + EVP_GCM_TLS_EXPLICIT_IV_LEN, zero, dataLen) == 0);
    if (!ok) {
        PRINT_ERR_MSG("The TLS 1.2 record after a new key is wrong");
    }

    EVP_CIPHER_CTX_free(dec);
    EVP_CIPHER_free(cipher);
    return !ok;
}

#ifdef TEST_FIPS_V7_REFUSED
/* Finalizing with no update has its own check. */
static int test_fips_v7_gcm_final(EVP_CIPHER* cipher, unsigned char* key,
    unsigned char* fixed)
{
    unsigned char out[16];
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int len = 0;
    int err = (ctx == NULL) ||
        (EVP_EncryptInit_ex2(ctx, cipher, key, NULL, NULL) != 1) ||
        (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED,
            EVP_GCM_TLS_FIXED_IV_LEN, fixed) != 1);

    ERR_clear_error();
    if (err || (EVP_EncryptFinal_ex(ctx, out, &len) == 1) ||
            (!test_fips_v7_not_supported())) {
        PRINT_ERR_MSG("A TLS IV was not refused on finalizing");
        err = 1;
    }

    EVP_CIPHER_CTX_free(ctx);
    return err;
}
#endif

static int test_fips_v7_gcm_fixed_iv(void)
{
    unsigned char key[32], fixed[EVP_GCM_TLS_FIXED_IV_LEN], iv[12];
    unsigned char aad[EVP_AEAD_TLS1_AAD_LEN] = { 0 };
    unsigned char rec[48] = { 0 };
    EVP_CIPHER* cipher = EVP_CIPHER_fetch(wpLibCtx, "AES-256-GCM", NULL);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int len = 0;
    int err;
#ifdef TEST_FIPS_V7_REFUSED
    unsigned char out[33];
    int done;
#endif

    test_fips_v7_fill(key, sizeof(key));
    test_fips_v7_fill(fixed, sizeof(fixed));
    aad[8] = 23;
    aad[9] = 3;
    aad[10] = 3;
    aad[12] = sizeof(rec) - EVP_GCM_TLS_TAG_LEN;

    err = (cipher == NULL) || (ctx == NULL) ||
        (EVP_EncryptInit_ex2(ctx, cipher, key, NULL, NULL) != 1) ||
        (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, sizeof(fixed),
            fixed) != 1);
#ifdef TEST_FIPS_V7_REFUSED
    if (!err && ((EVP_CIPHER_CTX_get_updated_iv(ctx, iv, sizeof(iv)) != 1) ||
            (memcmp(iv, fixed, sizeof(fixed)) != 0))) {
        PRINT_ERR_MSG("The TLS IV can not be read back");
        err = 1;
    }
    if (!err) {
        ERR_clear_error();
        memset(out, 0xAA, sizeof(out));
        done = EVP_EncryptUpdate(ctx, out, &len, key, sizeof(key)) == 1;
        if (done || (!test_fips_v7_not_supported()) ||
                (test_fips_v7_result(done, out, sizeof(key), sizeof(out)) ==
                 FIPS_V7_BAD_OUTPUT)) {
            PRINT_ERR_MSG("A TLS IV was not refused outside TLS");
            err = 1;
        }
    }
    if (!err) {
        err = test_fips_v7_gcm_final(cipher, key, fixed);
    }
#endif
    if (!err) {
        ERR_clear_error();
        err |= test_fips_v7_use(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_IV_GEN,
            sizeof(iv), iv) == 1, TEST_V7_REFUSED,
            "AES-256-GCM, fixed IV field outside TLS");
        ERR_clear_error();
        err |= test_fips_v7_use((EVP_CIPHER_CTX_ctrl(ctx,
            EVP_CTRL_AEAD_TLS1_AAD, sizeof(aad), aad) == EVP_GCM_TLS_TAG_LEN) &&
            (EVP_CipherUpdate(ctx, rec, &len, rec, sizeof(rec)) == 1) &&
            (len == (int)sizeof(rec)), TEST_V7_APPROVED,
            "AES-256-GCM, fixed IV field in a TLS 1.2 record");
    }
#ifdef TEST_FIPS_V7_REFUSED
    if (!err) {
        ERR_clear_error();
        if ((EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IV_FIXED, sizeof(fixed),
                fixed) == 1) || (!test_fips_v7_not_supported())) {
            PRINT_ERR_MSG("A second IV sequence for one key was not refused");
            err = 1;
        }
    }
#endif
    if (!err) {
        err = test_fips_v7_gcm_rekey(ctx, fixed);
    }
    /* TLS 1.2 has a 12-byte IV with a 4-byte fixed field and no other. */
    if (!err) {
        err = (EVP_EncryptInit_ex2(ctx, cipher, NULL, NULL, NULL) != 1) ||
            (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 16, NULL) !=
                1) ||
            (EVP_EncryptInit_ex2(ctx, NULL, key, NULL, NULL) != 1);
        if (err) {
            PRINT_ERR_MSG("Failed to set up a 16-byte IV");
        }
    }
    if (!err) {
        ERR_clear_error();
        err = test_fips_v7_use(EVP_CIPHER_CTX_ctrl(ctx,
            EVP_CTRL_GCM_SET_IV_FIXED, 8, key) == 1, TEST_V7_MODULE,
            "AES-256-GCM, 8-byte fixed IV field");
    }
    ERR_clear_error();

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return err;
}

static int test_fips_v7_gcm_tags(void)
{
    static const struct {
        int tagLen;
        int expected;
    } rows[] = {
        { 16, TEST_V7_APPROVED },
        { 12, TEST_V7_APPROVED },
        { 8, TEST_V7_MODULE }
    };
    unsigned char key[32], iv[12], msg[16], ct[16], tag[16], out[16];
    EVP_CIPHER* cipher = EVP_CIPHER_fetch(wpLibCtx, "AES-256-GCM", NULL);
    EVP_CIPHER_CTX* ctx;
    char name[80];
    size_t i;
    int len, fin, done, encrypted, err = 0;

    test_fips_v7_fill(key, sizeof(key));
    test_fips_v7_fill(iv, sizeof(iv));
    test_fips_v7_fill(msg, sizeof(msg));
    ctx = EVP_CIPHER_CTX_new();
    encrypted = (cipher != NULL) && (ctx != NULL) &&
        (EVP_EncryptInit_ex2(ctx, cipher, key, iv, NULL) == 1) &&
        (EVP_EncryptUpdate(ctx, ct, &len, msg, sizeof(msg)) == 1) &&
        (EVP_EncryptFinal_ex(ctx, ct + len, &len) == 1) &&
        (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, sizeof(tag),
            tag) == 1);
    EVP_CIPHER_CTX_free(ctx);
    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        ERR_clear_error();
        ctx = EVP_CIPHER_CTX_new();
        done = encrypted && (ctx != NULL) &&
            (EVP_DecryptInit_ex2(ctx, cipher, key, iv, NULL) == 1) &&
            (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, rows[i].tagLen,
                tag) == 1) &&
            (EVP_DecryptUpdate(ctx, out, &len, ct, sizeof(ct)) == 1) &&
            (EVP_DecryptFinal_ex(ctx, out + len, &fin) == 1);
        if (done && ((len + fin != (int)sizeof(msg)) ||
                (memcmp(out, msg, sizeof(msg)) != 0))) {
            PRINT_ERR_MSG("Wrong AES-GCM plaintext");
            err = 1;
        }
        snprintf(name, sizeof(name), "AES-256-GCM decryption, %d-byte tag",
            rows[i].tagLen);
        err |= test_fips_v7_report(done, test_fips_v7_reason(),
            rows[i].expected, name);
        EVP_CIPHER_CTX_free(ctx);
    }

    EVP_CIPHER_free(cipher);
    return err;
}
#endif

typedef struct FipsV7Group {
    const char* name;
    int found;
} FipsV7Group;

static int test_fips_v7_find_group(const OSSL_PARAM params[], void* arg)
{
    FipsV7Group* group = (FipsV7Group*)arg;
    const OSSL_PARAM* p = OSSL_PARAM_locate_const(params,
        OSSL_CAPABILITY_TLS_GROUP_NAME);
    const char* name = NULL;

    if ((p == NULL) || (!OSSL_PARAM_get_utf8_string_ptr(p, &name))) {
        return 0;
    }
    group->found |= (strcmp(name, group->name) == 0);
    return 1;
}

static int test_fips_v7_tls_groups(void)
{
    static const struct {
        const char* group;
        int expected;
    } rows[] = {
        { "secp256r1", TEST_V7_APPROVED },
#ifdef WP_HAVE_EC_P224
        { "secp224r1", TEST_V7_REFUSED },
#endif
        { "x448", TEST_V7_X448 },
        { "ffdhe2048", TEST_V7_DH }
    };
    FipsV7Group group;
    char name[80];
    size_t i;
    int err = 0;

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        group.name = rows[i].group;
        group.found = 0;
        if (OSSL_PROVIDER_get_capabilities(wpProv, "TLS-GROUP",
                test_fips_v7_find_group, &group) != 1) {
            PRINT_ERR_MSG("Cannot list the TLS groups");
            err = 1;
        }
        snprintf(name, sizeof(name), "TLS group %s", rows[i].group);
        err |= test_fips_v7_report(group.found, TEST_V7_NOT_OFFERED,
            rows[i].expected, name);
    }

    return err;
}

static EVP_PKEY* test_fips_v7_import(EVP_PKEY* key, int* err)
{
    unsigned char* der = NULL;
    const unsigned char* p;
    int len = i2d_PrivateKey(key, &der);
    EVP_PKEY* imported = NULL;

    if (len > 0) {
        p = der;
        imported = d2i_AutoPrivateKey_ex(NULL, &p, len, wpLibCtx, NULL);
        OPENSSL_clear_free(der, (size_t)len);
    }
    else {
        PRINT_ERR_MSG("OpenSSL did not encode the key");
        *err = 1;
    }

    return imported;
}

/* Key types that FIPS v7 does not approve. OpenSSL checks the secret. */
static int test_fips_v7_key_types(void)
{
    static const struct {
        const char* type;
        const char* group;
        const char* name;
        size_t secretLen;
        int expected;
        int import;
    } rows[] = {
        { "DH", "ffdhe2048", "DH", 256, TEST_V7_DH, 0 },
        { "DHX", "ffdhe2048", "DHX", 256, TEST_V7_DH, 0 },
        { "X25519", NULL, "X25519", 32, TEST_V7_X25519, 1 },
        { "X448", NULL, "X448", 56, TEST_V7_X448, 1 },
#if defined(WC_HAVE_FIPS_INDICATOR) && defined(WP_HAVE_ECDH) && \
    defined(WP_HAVE_EC_P192)
        { "EC", "P-192", "P-192", 24, TEST_V7_MODULE, 1 }
#endif
    };
    unsigned char out[257], check[256];
    char name[80];
    EVP_PKEY *key, *made, *peer, *wpKey;
    size_t i, outLen, checkLen;
    int done, reason, err = 0;

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        key = test_fips_v7_keygen(osslLibCtx, rows[i].type, rows[i].group);
        peer = test_fips_v7_keygen(osslLibCtx, rows[i].type, rows[i].group);
        if ((key == NULL) || (peer == NULL)) {
            PRINT_ERR_MSG("OpenSSL made no %s key", rows[i].name);
            EVP_PKEY_free(peer);
            EVP_PKEY_free(key);
            err = 1;
            continue;
        }
        ERR_clear_error();
        made = test_fips_v7_keygen(wpLibCtx, rows[i].type, rows[i].group);
        reason = test_fips_v7_reason();
        /* The hybrid group generates X25519 keys. */
        if (strcmp(rows[i].type, "X25519") != 0) {
            snprintf(name, sizeof(name), "%s key generation", rows[i].name);
            err |= test_fips_v7_report(made != NULL, reason, rows[i].expected,
                name);
        }

        if (rows[i].import) {
            wpKey = test_fips_v7_import(key, &err);
            reason = test_fips_v7_reason();
        }
        else {
            wpKey = made;
        }
        outLen = sizeof(out) - 1;
        checkLen = sizeof(check);
        done = 0;
        memset(out, 0xAA, sizeof(out));
        /* The first refusal gives the reason. */
        if (wpKey != NULL) {
            ERR_clear_error();
            done = test_fips_v7_derive(wpLibCtx, wpKey, peer, out, &outLen);
            reason = test_fips_v7_reason();
        }
        if (done && ((!test_fips_v7_derive(osslLibCtx, peer, wpKey, check,
                &checkLen)) || (outLen != checkLen) ||
                (memcmp(out, check, outLen) != 0))) {
            PRINT_ERR_MSG("Wrong %s secret", rows[i].name);
            err = 1;
        }
        if (test_fips_v7_result(done, out, rows[i].secretLen, sizeof(out)) ==
                FIPS_V7_BAD_OUTPUT) {
            PRINT_ERR_MSG("Bad output from %s key exchange", rows[i].name);
            err = 1;
        }
        if (rows[i].import && (wpKey != NULL)) {
            /* One byte short: it fails and writes nothing past the buffer. */
            memset(out, 0xAA, sizeof(out));
            outLen = rows[i].secretLen - 1;
            if (test_fips_v7_result(test_fips_v7_derive(wpLibCtx, wpKey, peer,
                    out, &outLen), out, rows[i].secretLen - 1, sizeof(out)) !=
                    FIPS_V7_REFUSED) {
                PRINT_ERR_MSG("Bad %s secret in a short buffer", rows[i].name);
                err = 1;
            }
        }
        snprintf(name, sizeof(name), "%s key exchange", rows[i].name);
        err |= test_fips_v7_report(done, reason, rows[i].expected, name);

        if (wpKey != made) {
            EVP_PKEY_free(wpKey);
        }
        EVP_PKEY_free(made);
        EVP_PKEY_free(peer);
        EVP_PKEY_free(key);
    }

    return err;
}

#ifdef WP_HAVE_TLS1_PRF
static int test_fips_v7_tls_prf_derive(OSSL_LIB_CTX* libCtx,
    const OSSL_PARAM* params, unsigned char* out, size_t outLen)
{
    EVP_KDF* kdf = EVP_KDF_fetch(libCtx, "TLS1-PRF",
        (libCtx == wpLibCtx) ? "provider=wolfprov" : NULL);
    EVP_KDF_CTX* ctx = EVP_KDF_CTX_new(kdf);
    int ok = (ctx != NULL) && (EVP_KDF_derive(ctx, out, outLen, params) == 1);

    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return ok;
}

static int test_fips_v7_tls_prf(void)
{
    static const struct {
        const char* name;
        const char* digest;
        const char* label;
        size_t seedLen;
        int expected;
    } rows[] = {
        { "TLS 1.2 key expansion", "SHA2-256", "key expansion", 64,
          TEST_V7_APPROVED },
        { "TLS 1.2 extended master secret", "SHA2-256",
          "extended master secret", 32, TEST_V7_APPROVED },
#ifdef WC_HAVE_FIPS_INDICATOR
        { "TLS 1.2 master secret, not extended", "SHA2-256", "master secret",
          64, TEST_V7_MODULE },
#endif
        { "TLS 1.0 key expansion", "MD5-SHA1", "key expansion", 64,
          TEST_V7_TLS1_0 }
    };
    unsigned char secret[48], seed[96], out[49], check[48];
    OSSL_PARAM params[4];
    size_t i, len;
    int done, reason, err = 0;

    test_fips_v7_fill(secret, sizeof(secret));
    test_fips_v7_fill(seed, sizeof(seed));
    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        len = strlen(rows[i].label);
        memcpy(seed, rows[i].label, len);
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
            (char*)rows[i].digest, 0);
        params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SECRET,
            secret, sizeof(secret));
        params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SEED,
            seed, len + rows[i].seedLen);
        params[3] = OSSL_PARAM_construct_end();
        ERR_clear_error();
        memset(out, 0xAA, sizeof(out));
        done = test_fips_v7_tls_prf_derive(wpLibCtx, params, out,
            sizeof(out) - 1);
        reason = test_fips_v7_reason();
        done = test_fips_v7_result(done, out, sizeof(out) - 1, sizeof(out));
        err |= (done == FIPS_V7_BAD_OUTPUT);
        if ((done == FIPS_V7_DONE) && ((!test_fips_v7_tls_prf_derive(
                osslLibCtx, params, check, sizeof(check))) ||
                (memcmp(out, check, sizeof(check)) != 0))) {
            PRINT_ERR_MSG("Wrong output from %s", rows[i].name);
            err = 1;
        }
        err |= test_fips_v7_report(done == FIPS_V7_DONE, reason,
            rows[i].expected, rows[i].name);
    }

    return err;
}
#endif

static int test_fips_v7_key_wrap(void)
{
    static const struct {
        const char* name;
        unsigned char fill;
        int expected;
    } rows[] = {
        { "AES-128-WRAP", 0xa6, TEST_V7_APPROVED },
        { "AES-128-WRAP with another check value", 0xa5, TEST_V7_MODULE }
    };
    unsigned char key[16], in[16], iv[8], out[32];
    EVP_CIPHER* cipher = EVP_CIPHER_fetch(wpLibCtx, "AES-128-WRAP",
        "provider=wolfprov");
    EVP_CIPHER_CTX* ctx;
    size_t i;
    int len, done, err = 0;

    test_fips_v7_fill(key, sizeof(key));
    test_fips_v7_fill(in, sizeof(in));
    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        memset(iv, rows[i].fill, sizeof(iv));
        ERR_clear_error();
        ctx = EVP_CIPHER_CTX_new();
        if (ctx != NULL) {
            EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
        }
        done = (ctx != NULL) &&
            (EVP_EncryptInit_ex2(ctx, cipher, key, iv, NULL) == 1) &&
            (EVP_EncryptUpdate(ctx, out, &len, in, sizeof(in)) == 1) &&
            (len == (int)sizeof(in) + 8);
        err |= test_fips_v7_report(done, test_fips_v7_reason(),
            rows[i].expected, rows[i].name);
        EVP_CIPHER_CTX_free(ctx);
    }

    EVP_CIPHER_free(cipher);
    return err;
}

static int test_fips_v7_md5_sha1(void)
{
    static const unsigned char abc[] = {
        0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d,
        0x28, 0xe1, 0x7f, 0x72, 0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a,
        0xba, 0x3e, 0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
    };
    unsigned char out[EVP_MAX_MD_SIZE];
    unsigned int outLen = 0;
    EVP_MD* md = EVP_MD_fetch(wpLibCtx, "MD5-SHA1", "provider=wolfprov");
    int done = (md != NULL) &&
        (EVP_Digest("abc", 3, out, &outLen, md, NULL) == 1) &&
        (outLen == sizeof(abc)) && (memcmp(out, abc, sizeof(abc)) == 0);

    EVP_MD_free(md);
    return test_fips_v7_report(done, test_fips_v7_reason(),
        TEST_V7_MD5_SHA1, "MD5-SHA1");
}

/* Each failure is named for what it is and clears the output. A wrong tag and a
 * success leave both alone. */
static int test_fips_v7_failures(void)
{
    static const struct {
        int rc;
        int reason;
    } rows[] = {
        { WC_NO_ERR_TRACE(HMAC_MIN_KEYLEN_E), PROV_R_NOT_SUPPORTED },
#ifdef WC_FIPS_AESGCM_NO_SHORT_NONCES
        { WC_NO_ERR_TRACE(FIPS_BAD_VALUE_E), PROV_R_NOT_SUPPORTED },
#endif
        { WC_NO_ERR_TRACE(BAD_FUNC_ARG), ERR_R_PASSED_INVALID_ARGUMENT },
        { WC_NO_ERR_TRACE(MEMORY_E), ERR_R_MALLOC_FAILURE },
        { WC_NO_ERR_TRACE(RNG_FAILURE_E), ERR_R_OPERATION_FAIL },
        { WC_NO_ERR_TRACE(AES_GCM_AUTH_E), 0 },
#ifndef WP_ALLOW_NON_FIPS
        { 1, PROV_R_NOT_SUPPORTED },
#elif defined(WC_HAVE_FIPS_INDICATOR)
        { 1, 0 },
#endif
        { 0, 0 }
    };
    unsigned char out[4], check[4];
    size_t i;
    int ok, reason, err = 0;

    for (i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
        memset(out, 0xAA, sizeof(out));
        memset(check, 0xAA, sizeof(check));
        if (rows[i].reason != 0) {
            memset(check, 0, sizeof(check) - 1);
        }
        ERR_clear_error();
        ok = wp_fips_rc_ok(rows[i].rc, "This test", out, sizeof(out) - 1);
        reason = ERR_GET_REASON(ERR_get_error());
        if ((ok != WP_RC_OK(rows[i].rc)) || (reason != rows[i].reason) ||
                (memcmp(out, check, sizeof(out)) != 0)) {
            PRINT_ERR_MSG("wolfCrypt result %d gave %d, reason %d", rows[i].rc,
                ok, reason);
            err = 1;
        }
    }

    return err;
}

/* The module completes these uses, but does not approve them. */
int test_fips_v7_not_approved(void* data)
{
#if defined(WP_HAVE_PBE) && defined(WC_HAVE_FIPS_INDICATOR)
    int res, reason, cleared = 0;
#endif
    int err = 0;

    (void)data;
    err |= test_fips_v7_failures();
    err |= test_fips_v7_md5();
    err |= test_fips_v7_md5_sha1();
    err |= test_fips_v7_des3();
    err |= test_fips_v7_key_types();
    err |= test_fips_v7_tls_groups();
#ifdef WP_HAVE_AESGCM
    err |= test_fips_v7_gcm_fixed_iv();
    err |= test_fips_v7_gcm_tags();
#endif
#ifdef WP_HAVE_TLS1_PRF
    err |= test_fips_v7_tls_prf();
#endif
    err |= test_fips_v7_key_wrap();
#if defined(WP_HAVE_PBE) && defined(WC_HAVE_FIPS_INDICATOR)
    ERR_clear_error();
    res = test_fips_v7_pbkdf2(16, 1000, 13, &cleared);
    reason = test_fips_v7_reason();
    err |= (res == FIPS_V7_BAD_OUTPUT) || (reason != TEST_V7_WOLFCRYPT) ||
        (!cleared);
    err |= test_fips_v7_report(res == FIPS_V7_DONE, reason, TEST_V7_MODULE,
        "PBKDF2 with a 104-bit output");
#endif
#if defined(WP_HAVE_AESGCM) || defined(WP_HAVE_AESCCM) || defined(WP_HAVE_GMAC)
    err |= test_fips_v7_iv_lens();
#endif
#ifdef WP_HAVE_RSA
    err |= test_fips_v7_rsa();
#endif
#if defined(WP_HAVE_ECDSA) && defined(WP_HAVE_EC_P256)
    err |= test_fips_v7_ecdsa();
#endif
#ifdef WP_HAVE_ED448
    err |= test_fips_v7_ed448();
#endif
#if defined(WP_HAVE_ECDH) && defined(WP_HAVE_EC_P224) && \
    defined(WP_HAVE_EC_P256)
    err |= test_fips_v7_ecdh_curves();
#endif
#if defined(WP_HAVE_HKDF) || defined(WP_HAVE_PBE)
    err |= test_fips_v7_kdf_digests();
#endif
#if defined(WP_HAVE_AESXTS) || defined(WP_HAVE_AESCFB)
    err |= test_fips_v7_block_lens();
#endif
#ifdef WP_HAVE_CMAC
    err |= test_fips_v7_cmac_lens();
#endif
    ERR_clear_error();

    return err;
}
#endif /* HAVE_FIPS >= 7.0 */
