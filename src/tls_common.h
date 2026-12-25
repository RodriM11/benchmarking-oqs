// SPDX-License-Identifier: Apache-2.0
#ifndef TLS_COMMON_H
#define TLS_COMMON_H

#include <openssl/ssl.h>

#include "pki.h"

typedef enum { PROTO_TLS, PROTO_DTLS, PROTO_QUIC } protocol;

int protocol_parse(const char *name, protocol *out);

// Contexts restricted to version 1.3, one key exchange group and one signature
// scheme, without session tickets. The client trusts only `root`.
SSL_CTX *server_ctx_new(protocol proto, const pki_chain *chain, const char *group, const char *sigalg);
SSL_CTX *client_ctx_new(protocol proto, X509 *root, const char *group, const char *sigalg);

#endif
