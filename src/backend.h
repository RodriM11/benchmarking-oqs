// SPDX-License-Identifier: Apache-2.0
#ifndef BACKEND_H
#define BACKEND_H

#include <stddef.h>
#include <stdint.h>

// A signature implementation under test. Functions return 0 on success; verify
// returns 0 only for a valid signature.
typedef struct backend {
	// Fails if the algorithm is unknown or not compiled in.
	int (*open)(const char *alg);
	void (*close)(void);
	size_t (*max_signature_len)(void);
	// Keys are opaque: raw buffers for liboqs, EVP_PKEY for OpenSSL. key_new
	// allocates outside the timed region; keygen fills in a fresh key pair.
	void *(*key_new)(void);
	int (*keygen)(void *key);
	void (*key_free)(void *key);
	int (*sign)(void *key, uint8_t *sig, size_t *sig_len, const uint8_t *msg, size_t msg_len);
	int (*verify)(void *key, const uint8_t *sig, size_t sig_len, const uint8_t *msg, size_t msg_len);
} backend;

extern const backend backend_liboqs;
extern const backend backend_openssl;

#endif
