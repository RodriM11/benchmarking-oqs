// SPDX-License-Identifier: Apache-2.0
//
// Times the computation in X.509, CMS and TLS 1.3 within one process, without
// a network, and prints every sample as JSON.

#include <getopt.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509_vfy.h>

#include "cli.h"
#include "measure.h"
#include "tls_common.h"

enum { MAX_LENGTHS = 16 };

typedef struct {
	const char *provider_dir;
	const char *alg;
	const char *spec;
	const char *sigalg;
	const char *group;
	size_t lengths[MAX_LENGTHS];
	size_t n_lengths;
	limits lim;
	counter_kind counter;
	int cpu;
	int status;
} config;

_Noreturn static void die_ssl(const char *what) {
	ERR_print_errors_fp(stderr);
	die(what);
}

// `bytes` is the size of the object the operation produces or consumes. A
// negative `content_len` means the operation has no content.
static void print_result(const config *cfg, const char *op, long content_len, size_t bytes, const sample_set *set) {
	printf("{\"type\":\"samples\",\"alg\":\"%s\",\"op\":\"%s\",\"msg_len\":", cfg->alg, op);
	if (content_len < 0) {
		printf("null");
	} else {
		printf("%ld", content_len);
	}
	printf(",\"bytes\":%zu,", bytes);
	sample_print(stdout, set);
	printf("}\n");
}

static size_t cert_len(const X509 *cert) {
	int len = i2d_X509(cert, NULL);
	if (len < 0) {
		die_ssl("cannot encode a certificate");
	}
	return (size_t)len;
}

static X509 *reparse(X509 *cert) {
	unsigned char *der = NULL;
	int len = i2d_X509(cert, &der);
	const unsigned char *p = der;
	X509 *copy = len > 0 ? d2i_X509(NULL, &p, len) : NULL;
	OPENSSL_free(der);
	if (copy == NULL) {
		die_ssl("cannot parse a certificate");
	}
	return copy;
}

static void bench_x509(const config *cfg, const pki_chain *chain, X509_STORE *store) {
	sample_set signs = {0}, verifies = {0};
	const EVP_MD *digest = pki_digest(chain->leaf_key);

	// Issuing a certificate, here a self-signed one so that one key is enough.
	X509 *cert = X509_dup(chain->leaf);
	if (cert == NULL || !X509_set_issuer_name(cert, X509_get_subject_name(cert))) {
		die_ssl("cannot prepare a certificate");
	}
	uint64_t started = measure_ns();
	for (size_t i = 0; i == 0 || keep_going(&cfg->lim, signs.len, started); i++) {
		sample s;
		if (!ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert), i + 10)) {
			die_ssl("cannot set the serial number");
		}
		measure_start(&s);
		int rc = X509_sign(cert, chain->leaf_key, digest);
		measure_stop(&s);
		if (rc <= 0) {
			die_ssl("signing a certificate failed");
		}
		if (i > 0) {
			sample_push(&signs, s);
		}
	}
	if (X509_verify(cert, chain->leaf_key) != 1) {
		die_ssl("an issued certificate does not verify");
	}
	print_result(cfg, "x509-issue", -1, cert_len(cert), &signs);
	X509_free(cert);

	// Parsing and verifying the chain a server sends. OpenSSL caches results in
	// X509 objects, hence the fresh copies.
	started = measure_ns();
	for (size_t i = 0; i == 0 || keep_going(&cfg->lim, verifies.len, started); i++) {
		sample s;
		unsigned char *leaf_der = NULL, *intermediate_der = NULL;
		int leaf_len = i2d_X509(chain->leaf, &leaf_der);
		int intermediate_len = i2d_X509(chain->intermediate, &intermediate_der);
		if (leaf_len <= 0 || intermediate_len <= 0) {
			die_ssl("cannot encode the chain");
		}
		const unsigned char *p = leaf_der, *q = intermediate_der;
		X509_STORE_CTX *ctx = X509_STORE_CTX_new();
		STACK_OF(X509) *untrusted = sk_X509_new_null();
		measure_start(&s);
		X509 *leaf = d2i_X509(NULL, &p, leaf_len);
		X509 *intermediate = d2i_X509(NULL, &q, intermediate_len);
		int ok = leaf != NULL && intermediate != NULL && sk_X509_push(untrusted, intermediate) &&
		         X509_STORE_CTX_init(ctx, store, leaf, untrusted) && X509_verify_cert(ctx) == 1;
		measure_stop(&s);
		if (!ok) {
			die_ssl("a valid certificate chain was rejected");
		}
		if (i > 0) {
			sample_push(&verifies, s);
		}
		X509_STORE_CTX_free(ctx);
		sk_X509_pop_free(untrusted, X509_free);
		X509_free(leaf);
		OPENSSL_free(leaf_der);
		OPENSSL_free(intermediate_der);
	}
	print_result(cfg, "x509-verify", -1, cert_len(chain->leaf) + cert_len(chain->intermediate), &verifies);
	sample_free(&signs);
	sample_free(&verifies);
}

static void bench_cms(const config *cfg, const pki_chain *chain, X509_STORE *store, size_t content_len) {
	sample_set signs = {0}, verifies = {0};
	const EVP_MD *digest = pki_digest(chain->leaf_key);
	unsigned char *content = xmalloc(content_len);
	unsigned char *der = NULL;
	int der_len = 0;
	STACK_OF(X509) *certs = sk_X509_new_null();
	const unsigned int flags = CMS_BINARY | CMS_NOSMIMECAP;

	memset(content, 0xA5, content_len);
	if (certs == NULL || !sk_X509_push(certs, chain->intermediate)) {
		die("out of memory");
	}
	// Schemes that hash by themselves still need a digest of the content for the
	// signed attributes.
	if (digest == NULL) {
		digest = EVP_sha512();
	}

	// Signing includes producing the DER encoding.
	uint64_t started = measure_ns();
	for (size_t i = 0; i == 0 || keep_going(&cfg->lim, signs.len, started); i++) {
		sample s;
		uint64_t id = i;
		memcpy(content, &id, content_len < sizeof(id) ? content_len : sizeof(id));
		OPENSSL_free(der);
		der = NULL;
		measure_start(&s);
		BIO *in = BIO_new_mem_buf(content, (int)content_len);
		CMS_ContentInfo *cms = CMS_sign(NULL, NULL, certs, in, flags | CMS_PARTIAL);
		int ok = cms != NULL && CMS_add1_signer(cms, chain->leaf, chain->leaf_key, digest, flags) != NULL &&
		         CMS_final(cms, in, NULL, flags) && (der_len = i2d_CMS_ContentInfo(cms, &der)) > 0;
		measure_stop(&s);
		if (!ok) {
			die_ssl("creating a CMS message failed");
		}
		if (i > 0) {
			sample_push(&signs, s);
		}
		CMS_ContentInfo_free(cms);
		BIO_free(in);
	}
	print_result(cfg, "cms-sign", (long)content_len, (size_t)der_len, &signs);

	// Verification includes parsing and checking the certificate chain.
	started = measure_ns();
	for (size_t i = 0; i == 0 || keep_going(&cfg->lim, verifies.len, started); i++) {
		sample s;
		const unsigned char *p = der;
		measure_start(&s);
		CMS_ContentInfo *cms = d2i_CMS_ContentInfo(NULL, &p, der_len);
		int ok = cms != NULL && CMS_verify(cms, NULL, store, NULL, NULL, flags) == 1;
		measure_stop(&s);
		if (!ok) {
			die_ssl("a valid CMS message was rejected");
		}
		if (i > 0) {
			sample_push(&verifies, s);
		}
		CMS_ContentInfo_free(cms);
	}
	print_result(cfg, "cms-verify", (long)content_len, (size_t)der_len, &verifies);

	sk_X509_free(certs);
	OPENSSL_free(der);
	free(content);
	sample_free(&signs);
	sample_free(&verifies);
}

// Lets one side run until it needs input, adding the cost to `total`. Returns
// the number of bytes it produced.
static size_t step(SSL *ssl, BIO *out, sample *total, int *finished) {
	sample s;
	size_t before = (size_t)BIO_ctrl_pending(out);
	measure_start(&s);
	int rc = SSL_do_handshake(ssl);
	measure_stop(&s);
	total->ns += s.ns;
	total->cycles += s.cycles;
	if (rc == 1) {
		*finished = 1;
	} else if (SSL_get_error(ssl, rc) != SSL_ERROR_WANT_READ) {
		die_ssl("the TLS handshake failed");
	}
	return (size_t)BIO_ctrl_pending(out) - before;
}

static void bench_tls(const config *cfg, const pki_chain *chain) {
	SSL_CTX *server_ctx = server_ctx_new(PROTO_TLS, chain, cfg->group, cfg->sigalg);
	X509 *root = reparse(chain->root);
	SSL_CTX *client_ctx = client_ctx_new(PROTO_TLS, root, cfg->group, cfg->sigalg);
	sample_set clients = {0}, servers = {0};
	size_t client_bytes = 0, server_bytes = 0;
	if (server_ctx == NULL || client_ctx == NULL) {
		die_ssl("cannot configure TLS");
	}

	uint64_t started = measure_ns();
	for (size_t i = 0; i == 0 || keep_going(&cfg->lim, clients.len, started); i++) {
		sample client_cost = {0}, server_cost = {0};
		int client_done = 0, server_done = 0;
		size_t from_client = 0, from_server = 0;
		SSL *client = SSL_new(client_ctx), *server = SSL_new(server_ctx);
		BIO *to_server = BIO_new(BIO_s_mem()), *to_client = BIO_new(BIO_s_mem());
		if (client == NULL || server == NULL || to_server == NULL || to_client == NULL || !BIO_up_ref(to_server) ||
		    !BIO_up_ref(to_client)) {
			die_ssl("cannot create TLS connections");
		}
		// An empty memory BIO must mean "try again", not end of file.
		BIO_set_mem_eof_return(to_server, -1);
		BIO_set_mem_eof_return(to_client, -1);
		SSL_set_bio(client, to_client, to_server);
		SSL_set_bio(server, to_server, to_client);
		SSL_set_connect_state(client);
		SSL_set_accept_state(server);
		while (!client_done || !server_done) {
			if (!client_done) {
				from_client += step(client, to_server, &client_cost, &client_done);
			}
			if (!server_done) {
				from_server += step(server, to_client, &server_cost, &server_done);
			}
		}
		if (SSL_get_verify_result(client) != X509_V_OK || SSL_version(client) != TLS1_3_VERSION) {
			die("the TLS handshake did not have the expected result");
		}
		if (i > 0) {
			sample_push(&clients, client_cost);
			sample_push(&servers, server_cost);
		}
		client_bytes = from_client > client_bytes ? from_client : client_bytes;
		server_bytes = from_server > server_bytes ? from_server : server_bytes;
		SSL_free(client);
		SSL_free(server);
	}
	print_result(cfg, "tls-client", -1, client_bytes, &clients);
	print_result(cfg, "tls-server", -1, server_bytes, &servers);
	SSL_CTX_free(client_ctx);
	SSL_CTX_free(server_ctx);
	X509_free(root);
	sample_free(&clients);
	sample_free(&servers);
}

static void *run(void *arg) {
	config *cfg = arg;
	pki_chain chain;
	cfg->status = EXIT_FAILURE;
	if (cfg->cpu >= 0 && pin_to_cpu(cfg->cpu) != 0) {
		die("cannot pin to the requested CPU");
	}
	if (measure_init(cfg->counter) != 0) {
		die("the requested cycle counter is unavailable");
	}
	if (pki_init(cfg->provider_dir) != 0) {
		die_ssl("cannot load oqs-provider");
	}
	if (pki_chain_new(&chain, cfg->spec) != 0) {
		die_ssl("cannot create a certificate chain");
	}
	X509_STORE *store = X509_STORE_new();
	if (store == NULL || !X509_STORE_add_cert(store, chain.root) || !X509_STORE_set_purpose(store, X509_PURPOSE_ANY)) {
		die_ssl("cannot create the trust store");
	}
	sample overhead = measure_overhead();
	printf("{\"type\":\"info\",\"counter\":\"%s\",\"overhead_ns\":%" PRIu64 ",\"overhead_cycles\":%" PRIu64 "}\n",
	       measure_counter_name(), overhead.ns, overhead.cycles);

	bench_x509(cfg, &chain, store);
	for (size_t i = 0; i < cfg->n_lengths; i++) {
		bench_cms(cfg, &chain, store, cfg->lengths[i]);
	}
	if (cfg->sigalg != NULL) {
		bench_tls(cfg, &chain);
	}
	X509_STORE_free(store);
	pki_chain_free(&chain);
	pki_cleanup();
	measure_cleanup();
	cfg->status = EXIT_SUCCESS;
	return NULL;
}

static void usage(void) {
	fprintf(stderr, "usage: bench_proto --provider DIR --alg LABEL --key SPEC [options]\n"
	                "  --key SPEC          OpenSSL key type, e.g. faest128f, EC:P-256 or RSA:2048\n"
	                "  --sigalg NAME       TLS signature scheme; without it TLS is skipped\n"
	                "  --group NAME        TLS key exchange (default X25519MLKEM768)\n"
	                "  --lengths N,N,...   CMS content lengths in bytes (default 1024)\n"
	                "  --max-iters N       samples per operation (default 1000)\n"
	                "  --min-iters N       samples taken even when over budget (default 10)\n"
	                "  --budget SECONDS    time budget per operation (default 1)\n"
	                "  --counter KIND      auto, perf, tsc or none (default auto)\n"
	                "  --cpu N             pin to this CPU\n");
	exit(EXIT_FAILURE);
}

int main(int argc, char **argv) {
	static const struct option options[] = {
	    {"provider", required_argument, NULL, 'P'},  {"alg", required_argument, NULL, 'a'},
	    {"key", required_argument, NULL, 'K'},       {"sigalg", required_argument, NULL, 's'},
	    {"group", required_argument, NULL, 'g'},     {"lengths", required_argument, NULL, 'l'},
	    {"max-iters", required_argument, NULL, 'n'}, {"min-iters", required_argument, NULL, 'm'},
	    {"budget", required_argument, NULL, 't'},    {"counter", required_argument, NULL, 'c'},
	    {"cpu", required_argument, NULL, 'p'},       {NULL, 0, NULL, 0},
	};
	config cfg = {
	    .group = "X25519MLKEM768",
	    .lengths = {1024},
	    .n_lengths = 1,
	    .lim = {.max_iters = 1000, .min_iters = 10, .budget_s = 1.0},
	    .counter = COUNTER_AUTO,
	    .cpu = -1,
	};
	int opt;
	while ((opt = getopt_long(argc, argv, "", options, NULL)) != -1) {
		switch (opt) {
		case 'P':
			cfg.provider_dir = optarg;
			break;
		case 'a':
			cfg.alg = optarg;
			break;
		case 'K':
			cfg.spec = optarg;
			break;
		case 's':
			cfg.sigalg = optarg;
			break;
		case 'g':
			cfg.group = optarg;
			break;
		case 'l':
			cfg.n_lengths = parse_size_list(optarg, cfg.lengths, MAX_LENGTHS);
			break;
		case 'n':
			cfg.lim.max_iters = parse_size(optarg);
			break;
		case 'm':
			cfg.lim.min_iters = parse_size(optarg);
			break;
		case 't':
			cfg.lim.budget_s = parse_seconds(optarg);
			break;
		case 'c':
			cfg.counter = parse_counter(optarg);
			break;
		case 'p':
			cfg.cpu = (int)parse_size(optarg);
			break;
		default:
			usage();
		}
	}
	if (cfg.provider_dir == NULL || cfg.alg == NULL || cfg.spec == NULL || optind != argc || cfg.lim.min_iters == 0 ||
	    cfg.lim.max_iters < cfg.lim.min_iters) {
		usage();
	}
	run_with_large_stack(run, &cfg);
	return cfg.status;
}
