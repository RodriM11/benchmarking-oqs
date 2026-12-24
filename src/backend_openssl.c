// SPDX-License-Identifier: Apache-2.0
//
// ECDSA P-256 with SHA-256, the classical baseline.

#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

#include "backend.h"

static const size_t max_signature_len = 72;

typedef struct {
	EVP_PKEY *pkey;
} ossl_key;

static int ossl_open(const char *name) { return strcmp(name, "ECDSA-P256") == 0 ? 0 : -1; }

static void ossl_close(void) {}

static size_t ossl_max_signature_len(void) { return max_signature_len; }

static void *ossl_key_new(void) { return calloc(1, sizeof(ossl_key)); }

static int ossl_keygen(void *key) {
	EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
	((ossl_key *)key)->pkey = pkey;
	return pkey == NULL ? -1 : 0;
}

static void ossl_key_free(void *key) {
	if (key != NULL) {
		EVP_PKEY_free(((ossl_key *)key)->pkey);
		free(key);
	}
}

static int ossl_sign(void *key, uint8_t *sig, size_t *sig_len, const uint8_t *msg, size_t msg_len) {
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	*sig_len = max_signature_len;
	int ok = ctx != NULL && EVP_DigestSignInit_ex(ctx, NULL, "SHA256", NULL, NULL, ((ossl_key *)key)->pkey, NULL) > 0 &&
	         EVP_DigestSign(ctx, sig, sig_len, msg, msg_len) > 0;
	EVP_MD_CTX_free(ctx);
	return ok ? 0 : -1;
}

static int ossl_verify(void *key, const uint8_t *sig, size_t sig_len, const uint8_t *msg, size_t msg_len) {
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	int ok = ctx != NULL &&
	         EVP_DigestVerifyInit_ex(ctx, NULL, "SHA256", NULL, NULL, ((ossl_key *)key)->pkey, NULL) > 0 &&
	         EVP_DigestVerify(ctx, sig, sig_len, msg, msg_len) == 1;
	EVP_MD_CTX_free(ctx);
	return ok ? 0 : -1;
}

const backend backend_openssl = {
    ossl_open, ossl_close, ossl_max_signature_len, ossl_key_new, ossl_keygen, ossl_key_free, ossl_sign, ossl_verify,
};
