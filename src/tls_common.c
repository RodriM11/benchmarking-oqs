// SPDX-License-Identifier: Apache-2.0
#include "tls_common.h"

#include <string.h>

#include <openssl/quic.h>

static const unsigned char alpn[] = {5, 'b', 'e', 'n', 'c', 'h'};

int protocol_parse(const char *name, protocol *out) {
	static const char *const names[] = {"tls", "dtls", "quic"};
	for (int i = 0; i < 3; i++) {
		if (strcmp(name, names[i]) == 0) {
			*out = (protocol)i;
			return 0;
		}
	}
	return -1;
}

static int select_alpn(SSL *ssl, const unsigned char **out, unsigned char *out_len, const unsigned char *in,
                       unsigned int in_len, void *arg) {
	(void)ssl;
	(void)arg;
	return SSL_select_next_proto((unsigned char **)out, out_len, alpn, sizeof(alpn), in, in_len) ==
	               OPENSSL_NPN_NEGOTIATED
	           ? SSL_TLSEXT_ERR_OK
	           : SSL_TLSEXT_ERR_ALERT_FATAL;
}

static int configure(SSL_CTX *ctx, protocol proto, const char *group, const char *sigalg) {
	int version = proto == PROTO_DTLS ? DTLS1_3_VERSION : TLS1_3_VERSION;
	// The default certificate list limit of 100 kB is below some UOV and QR-UOV chains.
	SSL_CTX_set_max_cert_list(ctx, 16L * 1024 * 1024);
	SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
	return SSL_CTX_set_min_proto_version(ctx, version) && SSL_CTX_set1_groups_list(ctx, group) &&
	       SSL_CTX_set1_sigalgs_list(ctx, sigalg);
}

SSL_CTX *server_ctx_new(protocol proto, const pki_chain *chain, const char *group, const char *sigalg) {
	const SSL_METHOD *method = proto == PROTO_TLS    ? TLS_server_method()
	                           : proto == PROTO_DTLS ? DTLS_server_method()
	                                                 : OSSL_QUIC_server_method();
	SSL_CTX *ctx = SSL_CTX_new(method);
	if (ctx == NULL || !configure(ctx, proto, group, sigalg) || !SSL_CTX_set_num_tickets(ctx, 0) ||
	    SSL_CTX_use_certificate(ctx, chain->leaf) != 1 || SSL_CTX_use_PrivateKey(ctx, chain->leaf_key) != 1 ||
	    !SSL_CTX_add1_chain_cert(ctx, chain->intermediate)) {
		SSL_CTX_free(ctx);
		return NULL;
	}
	SSL_CTX_set_alpn_select_cb(ctx, select_alpn, NULL);
	return ctx;
}

SSL_CTX *client_ctx_new(protocol proto, X509 *root, const char *group, const char *sigalg) {
	const SSL_METHOD *method = proto == PROTO_TLS    ? TLS_client_method()
	                           : proto == PROTO_DTLS ? DTLS_client_method()
	                                                 : OSSL_QUIC_client_method();
	SSL_CTX *ctx = SSL_CTX_new(method);
	if (ctx == NULL || !configure(ctx, proto, group, sigalg) ||
	    !X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), root) || SSL_CTX_set_alpn_protos(ctx, alpn, sizeof(alpn))) {
		SSL_CTX_free(ctx);
		return NULL;
	}
	SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
	return ctx;
}
