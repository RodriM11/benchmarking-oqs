// SPDX-License-Identifier: Apache-2.0
#include <stdlib.h>
#include <string.h>

#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>

#include "backend.h"

typedef struct {
	const char *name;
	const char *type;
	const char *curve;
	unsigned int bits;
	const char *digest;
	size_t max_sig;
} classical_alg;

// Digests follow the TLS 1.3 signature schemes (RFC 8446, section 4.2.3).
static const classical_alg algs[] = {
    {"ECDSA-P256", "EC", "P-256", 0, "SHA256", 72},  {"ECDSA-P384", "EC", "P-384", 0, "SHA384", 104},
    {"ECDSA-P521", "EC", "P-521", 0, "SHA512", 139}, {"Ed25519", "ED25519", NULL, 0, NULL, 64},
    {"RSA-2048", "RSA", NULL, 2048, "SHA256", 256},  {"RSA-3072", "RSA", NULL, 3072, "SHA256", 384},
};

typedef struct {
	EVP_PKEY *pkey;
} ossl_key;

static const classical_alg *alg;

static int ossl_open(const char *name) {
	for (size_t i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
		if (strcmp(algs[i].name, name) == 0) {
			alg = &algs[i];
			return 0;
		}
	}
	return -1;
}

static void ossl_close(void) { alg = NULL; }

static size_t ossl_max_signature_len(void) { return alg->max_sig; }

static void *ossl_key_new(void) { return calloc(1, sizeof(ossl_key)); }

static int ossl_keygen(void *key) {
	EVP_PKEY *pkey;
	if (alg->curve != NULL) {
		pkey = EVP_PKEY_Q_keygen(NULL, NULL, alg->type, alg->curve);
	} else if (alg->bits != 0) {
		pkey = EVP_PKEY_Q_keygen(NULL, NULL, alg->type, (size_t)alg->bits);
	} else {
		pkey = EVP_PKEY_Q_keygen(NULL, NULL, alg->type);
	}
	((ossl_key *)key)->pkey = pkey;
	return pkey == NULL ? -1 : 0;
}

static void ossl_key_free(void *key) {
	if (key != NULL) {
		EVP_PKEY_free(((ossl_key *)key)->pkey);
		free(key);
	}
}

static int use_pss(EVP_PKEY_CTX *pctx) {
	return alg->bits == 0 || (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) > 0 &&
	                          EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) > 0);
}

static int ossl_sign(void *key, uint8_t *sig, size_t *sig_len, const uint8_t *msg, size_t msg_len) {
	EVP_PKEY_CTX *pctx = NULL;
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	*sig_len = alg->max_sig;
	int ok = ctx != NULL &&
	         EVP_DigestSignInit_ex(ctx, &pctx, alg->digest, NULL, NULL, ((ossl_key *)key)->pkey, NULL) > 0 &&
	         use_pss(pctx) && EVP_DigestSign(ctx, sig, sig_len, msg, msg_len) > 0;
	EVP_MD_CTX_free(ctx);
	return ok ? 0 : -1;
}

static int ossl_verify(void *key, const uint8_t *sig, size_t sig_len, const uint8_t *msg, size_t msg_len) {
	EVP_PKEY_CTX *pctx = NULL;
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	int ok = ctx != NULL &&
	         EVP_DigestVerifyInit_ex(ctx, &pctx, alg->digest, NULL, NULL, ((ossl_key *)key)->pkey, NULL) > 0 &&
	         use_pss(pctx) && EVP_DigestVerify(ctx, sig, sig_len, msg, msg_len) == 1;
	EVP_MD_CTX_free(ctx);
	return ok ? 0 : -1;
}

const backend backend_openssl = {
    ossl_open, ossl_close, ossl_max_signature_len, ossl_key_new, ossl_keygen, ossl_key_free, ossl_sign, ossl_verify,
};
