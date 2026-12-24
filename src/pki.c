// SPDX-License-Identifier: Apache-2.0
#include "pki.h"

#include <stdlib.h>
#include <string.h>

#include <openssl/provider.h>
#include <openssl/x509v3.h>

static OSSL_PROVIDER *default_provider, *oqs_provider;

int pki_init(const char *provider_dir) {
	default_provider = OSSL_PROVIDER_load(NULL, "default");
	if (default_provider == NULL || !OSSL_PROVIDER_set_default_search_path(NULL, provider_dir)) {
		return -1;
	}
	oqs_provider = OSSL_PROVIDER_load(NULL, "oqsprovider");
	return oqs_provider == NULL ? -1 : 0;
}

void pki_cleanup(void) {
	OSSL_PROVIDER_unload(oqs_provider);
	OSSL_PROVIDER_unload(default_provider);
}

EVP_PKEY *pki_keygen(const char *spec) {
	const char *parameter = strchr(spec, ':');
	if (parameter == NULL) {
		return EVP_PKEY_Q_keygen(NULL, NULL, spec);
	}
	parameter++;
	if (strncmp(spec, "EC:", 3) == 0) {
		return EVP_PKEY_Q_keygen(NULL, NULL, "EC", parameter);
	}
	if (strncmp(spec, "RSA:", 4) == 0) {
		return EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)strtoul(parameter, NULL, 10));
	}
	return NULL;
}

const EVP_MD *pki_digest(const EVP_PKEY *pkey) {
	if (EVP_PKEY_is_a(pkey, "RSA")) {
		return EVP_sha256();
	}
	if (EVP_PKEY_is_a(pkey, "EC")) {
		int bits = EVP_PKEY_get_bits(pkey);
		return bits <= 256 ? EVP_sha256() : bits <= 384 ? EVP_sha384() : EVP_sha512();
	}
	return NULL;
}

static int add_extension(X509 *cert, X509 *issuer, int nid, const char *value) {
	X509V3_CTX ctx;
	X509V3_set_ctx_nodb(&ctx);
	X509V3_set_ctx(&ctx, issuer, cert, NULL, NULL, 0);
	X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &ctx, nid, value);
	int ok = ext != NULL && X509_add_ext(cert, ext, -1);
	X509_EXTENSION_free(ext);
	return ok;
}

// `issuer` is NULL for a self-signed root.
static X509 *make_cert(const char *name, EVP_PKEY *key, X509 *issuer, EVP_PKEY *issuer_key, long serial, int is_ca) {
	X509 *cert = X509_new();
	X509_NAME *subject = X509_NAME_new();
	X509 *signer = issuer != NULL ? issuer : cert;
	int ok = cert != NULL && subject != NULL &&
	         X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_ASC, (const unsigned char *)name, -1, -1, 0) &&
	         X509_set_version(cert, X509_VERSION_3) && ASN1_INTEGER_set(X509_get_serialNumber(cert), serial) &&
	         X509_gmtime_adj(X509_getm_notBefore(cert), -3600) != NULL &&
	         X509_gmtime_adj(X509_getm_notAfter(cert), 30L * 24 * 3600) != NULL &&
	         X509_set_subject_name(cert, subject) && X509_set_pubkey(cert, key) &&
	         X509_set_issuer_name(cert, X509_get_subject_name(signer)) &&
	         add_extension(cert, signer, NID_basic_constraints, is_ca ? "critical,CA:TRUE" : "critical,CA:FALSE") &&
	         add_extension(cert, signer, NID_key_usage,
	                       is_ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature") &&
	         add_extension(cert, signer, NID_subject_key_identifier, "hash") &&
	         add_extension(cert, signer, NID_authority_key_identifier, "keyid") &&
	         (is_ca || add_extension(cert, signer, NID_subject_alt_name, "DNS:localhost")) &&
	         X509_sign(cert, issuer_key, pki_digest(issuer_key)) > 0;
	X509_NAME_free(subject);
	if (!ok) {
		X509_free(cert);
		return NULL;
	}
	return cert;
}

int pki_chain_new(pki_chain *chain, const char *spec) {
	EVP_PKEY *root_key = pki_keygen(spec);
	EVP_PKEY *intermediate_key = pki_keygen(spec);
	memset(chain, 0, sizeof(*chain));
	chain->leaf_key = pki_keygen(spec);
	if (root_key != NULL && intermediate_key != NULL && chain->leaf_key != NULL) {
		chain->root = make_cert("Benchmark root", root_key, NULL, root_key, 1, 1);
	}
	if (chain->root != NULL) {
		chain->intermediate = make_cert("Benchmark intermediate", intermediate_key, chain->root, root_key, 2, 1);
	}
	if (chain->intermediate != NULL) {
		chain->leaf = make_cert("localhost", chain->leaf_key, chain->intermediate, intermediate_key, 3, 0);
	}
	EVP_PKEY_free(root_key);
	EVP_PKEY_free(intermediate_key);
	if (chain->leaf == NULL) {
		pki_chain_free(chain);
		return -1;
	}
	return 0;
}

void pki_chain_free(pki_chain *chain) {
	EVP_PKEY_free(chain->leaf_key);
	X509_free(chain->root);
	X509_free(chain->intermediate);
	X509_free(chain->leaf);
	memset(chain, 0, sizeof(*chain));
}
