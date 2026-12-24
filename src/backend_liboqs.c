// SPDX-License-Identifier: Apache-2.0
#include <stdlib.h>
#include <string.h>

#include <oqs/oqs.h>

#include "backend.h"

// Public key first, secret key after it, in one allocation.
typedef struct {
	uint8_t *pk;
	uint8_t *sk;
} oqs_key;

static OQS_SIG *sig_alg;

static int oqs_open(const char *alg) {
	OQS_init();
	sig_alg = OQS_SIG_new(alg);
	return sig_alg == NULL ? -1 : 0;
}

static void oqs_close(void) {
	OQS_SIG_free(sig_alg);
	sig_alg = NULL;
	OQS_destroy();
}

static size_t oqs_max_signature_len(void) { return sig_alg->length_signature; }

static void oqs_key_free(void *key) {
	oqs_key *k = key;
	if (k != NULL) {
		free(k->pk);
		free(k);
	}
}

static void *oqs_key_new(void) {
	oqs_key *k = calloc(1, sizeof(*k));
	if (k == NULL) {
		return NULL;
	}
	size_t len = sig_alg->length_public_key + sig_alg->length_secret_key;
	k->pk = malloc(len);
	if (k->pk == NULL) {
		free(k);
		return NULL;
	}
	// Touch every page now: UOV keys reach megabytes, and the page faults would
	// otherwise be counted as key generation.
	memset(k->pk, 0xA5, len);
	k->sk = k->pk + sig_alg->length_public_key;
	return k;
}

static int oqs_keygen(void *key) {
	oqs_key *k = key;
	return OQS_SIG_keypair(sig_alg, k->pk, k->sk) == OQS_SUCCESS ? 0 : -1;
}

static int oqs_sign(void *key, uint8_t *sig, size_t *sig_len, const uint8_t *msg, size_t msg_len) {
	return OQS_SIG_sign(sig_alg, sig, sig_len, msg, msg_len, ((oqs_key *)key)->sk) == OQS_SUCCESS ? 0 : -1;
}

static int oqs_verify(void *key, const uint8_t *sig, size_t sig_len, const uint8_t *msg, size_t msg_len) {
	return OQS_SIG_verify(sig_alg, msg, msg_len, sig, sig_len, ((oqs_key *)key)->pk) == OQS_SUCCESS ? 0 : -1;
}

const backend backend_liboqs = {
    oqs_open, oqs_close, oqs_max_signature_len, oqs_key_new, oqs_keygen, oqs_key_free, oqs_sign, oqs_verify,
};
