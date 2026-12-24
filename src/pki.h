// SPDX-License-Identifier: Apache-2.0
#ifndef PKI_H
#define PKI_H

#include <openssl/evp.h>
#include <openssl/x509.h>

// Root, one intermediate and a leaf, all using the same algorithm. A server
// sends the leaf and the intermediate, as on the public web.
typedef struct {
	EVP_PKEY *leaf_key;
	X509 *root;
	X509 *intermediate;
	X509 *leaf;
} pki_chain;

// Loads the default provider, and oqs-provider from `provider_dir`.
int pki_init(const char *provider_dir);
void pki_cleanup(void);

// `spec` is an OpenSSL key type with an optional parameter: "faest128f",
// "ML-DSA-44", "EC:P-256" or "RSA:2048".
EVP_PKEY *pki_keygen(const char *spec);

// Digest to use with a key, or NULL if the algorithm hashes by itself.
const EVP_MD *pki_digest(const EVP_PKEY *pkey);

int pki_chain_new(pki_chain *chain, const char *spec);
void pki_chain_free(pki_chain *chain);

#endif
