// SPDX-License-Identifier: Apache-2.0
//
// Times complete handshakes between two processes over real sockets.
//
//   bench_net server ...   creates a certificate chain, writes the root
//                          certificate to a file, prints "ready" and serves
//   bench_net client ...   connects repeatedly and prints every sample as JSON

#include <arpa/inet.h>
#include <getopt.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/pem.h>

#include "cli.h"
#include "measure.h"
#include "tls_common.h"

enum {
	MAX_CONNECTIONS = 64,
	// Clients connect one at a time; anything this old lost its peer.
	CONNECTION_LIFETIME_S = 60,
	CLIENT_TIMEOUT_S = 30,
	// Give up on a setup in which the first attempts all fail.
	MAX_INITIAL_FAILURES = 3,
};

typedef struct {
	int is_server;
	const char *provider_dir;
	const char *alg;
	const char *spec;
	const char *sigalg;
	const char *group;
	const char *root_file;
	const char *address;
	int port;
	protocol proto;
	int retry;
	limits lim;
	int cpu;
	int status;
} config;

typedef struct {
	SSL *ssl;
	enum { HANDSHAKE, WRITE, WAIT_CLOSE } state;
	uint64_t created;
} connection;

_Noreturn static void die_ssl(const char *what) {
	ERR_print_errors_fp(stderr);
	die(what);
}

static struct sockaddr_in socket_address(const config *cfg) {
	struct sockaddr_in addr = {0};
	addr.sin_family = AF_INET;
	addr.sin_port = htons((uint16_t)cfg->port);
	if (inet_pton(AF_INET, cfg->address, &addr.sin_addr) != 1) {
		die("the address must be numeric IPv4");
	}
	return addr;
}

static int listen_on(const config *cfg, int type) {
	struct sockaddr_in addr = socket_address(cfg);
	int one = 1;
	int fd = socket(AF_INET, type, 0);
	if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) != 0 ||
	    bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || (type == SOCK_STREAM && listen(fd, 16) != 0)) {
		die("cannot listen on the requested address");
	}
	return fd;
}

static void announce_ready(void) {
	printf("ready\n");
	fflush(stdout);
}

static void set_timeout(int fd) {
	struct timeval tv = {.tv_sec = CLIENT_TIMEOUT_S};
	setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

static void set_nodelay(int fd) {
	int one = 1;
	setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

// The client opens one connection at a time, so this need not be concurrent.
static void serve_tls(const config *cfg, SSL_CTX *ctx) {
	int listener = listen_on(cfg, SOCK_STREAM);
	announce_ready();
	for (;;) {
		int fd = accept(listener, NULL, NULL);
		if (fd < 0) {
			continue;
		}
		char byte = 0;
		SSL *ssl = SSL_new(ctx);
		set_nodelay(fd);
		set_timeout(fd);
		if (ssl != NULL && SSL_set_fd(ssl, fd) == 1 && SSL_accept(ssl) == 1 && SSL_write(ssl, "x", 1) == 1) {
			SSL_read(ssl, &byte, 1); // returns when the client closes
		}
		ERR_clear_error();
		SSL_free(ssl);
		close(fd);
	}
}

// Advances a connection as far as possible. Returns 0 once it is over.
static int serve_connection(connection *c, protocol proto) {
	int rc = 0;
	if (c->state == HANDSHAKE) {
		rc = SSL_do_handshake(c->ssl);
		if (rc == 1) {
			c->state = WRITE;
		}
	}
	if (c->state == WRITE) {
		size_t written = 0;
		rc = proto == PROTO_QUIC ? SSL_write_ex2(c->ssl, "x", 1, SSL_WRITE_FLAG_CONCLUDE, &written)
		                         : SSL_write_ex(c->ssl, "x", 1, &written);
		if (rc == 1) {
			c->state = WAIT_CLOSE;
		}
	}
	if (c->state == WAIT_CLOSE) {
		char byte;
		rc = SSL_read(c->ssl, &byte, 1);
	}
	int error = SSL_get_error(c->ssl, rc);
	return error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE;
}

static int poll_timeout_ms(SSL *listener, const connection *connections, size_t n) {
	int best = 1000;
	for (size_t i = 0; i <= n; i++) {
		struct timeval tv;
		int infinite = 1;
		SSL *ssl = i == n ? listener : connections[i].ssl;
		if (SSL_get_event_timeout(ssl, &tv, &infinite) == 1 && !infinite && tv.tv_sec < 1) {
			int ms = (int)((tv.tv_usec + 999) / 1000);
			best = ms < best ? ms : best;
		}
	}
	return best;
}

// QUIC and DTLS: one event loop, since a client that vanished (its closing
// message can be lost) must not keep the next one waiting.
static void serve_datagrams(const config *cfg, SSL_CTX *ctx) {
	connection connections[MAX_CONNECTIONS];
	size_t n = 0;
	int fd = listen_on(cfg, SOCK_DGRAM);
	SSL *listener = SSL_new_listener(ctx, cfg->retry ? 0 : SSL_LISTENER_FLAG_NO_VALIDATE);
	BIO *bio = BIO_new_dgram(fd, BIO_CLOSE);
	if (listener == NULL || bio == NULL || !BIO_socket_nbio(fd, 1)) {
		die_ssl("cannot create the listener");
	}
	SSL_set_bio(listener, bio, bio);
	if (!SSL_listen(listener) || !SSL_set_blocking_mode(listener, 0)) {
		die_ssl("cannot create the listener");
	}
	announce_ready();
	for (;;) {
		struct pollfd pfd = {.fd = fd, .events = POLLIN};
		poll(&pfd, 1, poll_timeout_ms(listener, connections, n));
		SSL_handle_events(listener);
		while (n < MAX_CONNECTIONS) {
			SSL *ssl = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
			if (ssl == NULL) {
				break;
			}
			SSL_set_blocking_mode(ssl, 0);
			connections[n++] = (connection){ssl, HANDSHAKE, measure_ns()};
		}
		for (size_t i = 0; i < n;) {
			connection *c = &connections[i];
			SSL_handle_events(c->ssl);
			int expired = measure_ns() - c->created > CONNECTION_LIFETIME_S * UINT64_C(1000000000);
			if (serve_connection(c, cfg->proto) && !expired) {
				i++;
				continue;
			}
			SSL_free(c->ssl);
			connections[i] = connections[--n];
		}
		ERR_clear_error();
	}
}

static void run_server(const config *cfg) {
	pki_chain chain;
	if (pki_chain_new(&chain, cfg->spec) != 0) {
		die_ssl("cannot create a certificate chain");
	}
	SSL_CTX *ctx = server_ctx_new(cfg->proto, &chain, cfg->group, cfg->sigalg);
	BIO *out = BIO_new_file(cfg->root_file, "w");
	if (ctx == NULL || out == NULL || !PEM_write_bio_X509(out, chain.root)) {
		die_ssl("cannot configure the server");
	}
	BIO_free(out);
	signal(SIGPIPE, SIG_IGN);
	if (cfg->proto == PROTO_TLS) {
		serve_tls(cfg, ctx);
	} else {
		serve_datagrams(cfg, ctx);
	}
}

// Waits until `ssl` can make progress. Returns 0 when it cannot: the deadline
// has passed or the last call failed for good.
static int client_wait(SSL *ssl, int rc, int fd, uint64_t deadline) {
	int error = SSL_get_error(ssl, rc);
	uint64_t now = measure_ns();
	struct timeval tv;
	int infinite = 1;
	if ((error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) || now >= deadline) {
		return 0;
	}
	uint64_t wait = deadline - now;
	if (SSL_get_event_timeout(ssl, &tv, &infinite) == 1 && !infinite) {
		uint64_t event = (uint64_t)tv.tv_sec * 1000000000u + (uint64_t)tv.tv_usec * 1000u;
		wait = event < wait ? event : wait;
	}
	struct pollfd pfd = {.fd = fd, .events = error == SSL_ERROR_WANT_WRITE ? POLLOUT : POLLIN};
	poll(&pfd, 1, (int)((wait + 999999) / 1000000));
	SSL_handle_events(ssl);
	return 1;
}

static int attach_socket(SSL *ssl, int fd, const struct sockaddr_in *addr, protocol proto) {
	if (proto == PROTO_TLS) {
		return SSL_set_fd(ssl, fd) == 1;
	}
	BIO *bio = BIO_new_dgram(fd, BIO_NOCLOSE);
	BIO_ADDR *peer = BIO_ADDR_new();
	int ok = bio != NULL && peer != NULL &&
	         BIO_ADDR_rawmake(peer, AF_INET, &addr->sin_addr, sizeof(addr->sin_addr), addr->sin_port) &&
	         BIO_ctrl_set_connected(bio, peer) > 0;
	SSL_set_bio(ssl, bio, bio);
	if (proto == PROTO_QUIC) {
		ok = ok && SSL_set_blocking_mode(ssl, 0) && SSL_set1_initial_peer_addr(ssl, peer);
	}
	BIO_ADDR_free(peer);
	return ok;
}

// One connection. `handshake` ends when the client may send data, `first_byte`
// when it has received the first byte from the server; both start before the
// first packet, so TLS includes the TCP handshake.
static int connect_once(const config *cfg, SSL_CTX *ctx, uint64_t *handshake, uint64_t *first_byte) {
	struct sockaddr_in addr = socket_address(cfg);
	int fd = socket(AF_INET, cfg->proto == PROTO_TLS ? SOCK_STREAM : SOCK_DGRAM, 0);
	SSL *ssl = SSL_new(ctx);
	char byte;
	int rc, ok = 0;
	if (fd < 0 || ssl == NULL) {
		die_ssl("cannot create a connection");
	}
	set_timeout(fd);
	if (cfg->proto == PROTO_TLS) {
		set_nodelay(fd);
	}
	uint64_t start = measure_ns();
	uint64_t deadline = start + CLIENT_TIMEOUT_S * UINT64_C(1000000000);
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && BIO_socket_nbio(fd, 1) &&
	    attach_socket(ssl, fd, &addr, cfg->proto)) {
		while ((rc = SSL_connect(ssl)) != 1 && client_wait(ssl, rc, fd, deadline)) {
		}
		if (rc == 1) {
			*handshake = measure_ns() - start;
			while ((rc = SSL_read(ssl, &byte, 1)) != 1 && client_wait(ssl, rc, fd, deadline)) {
			}
			*first_byte = measure_ns() - start;
			ok = rc == 1 && SSL_get_verify_result(ssl) == X509_V_OK;
			if (cfg->proto == PROTO_QUIC) {
				SSL_shutdown_ex(ssl, SSL_SHUTDOWN_FLAG_RAPID, NULL, 0);
			} else {
				SSL_shutdown(ssl);
			}
		}
	}
	SSL_free(ssl);
	close(fd);
	return ok;
}

static void print_result(const config *cfg, const char *what, size_t failures, const sample_set *set) {
	static const char *const names[] = {"tls", "dtls", "quic"};
	printf("{\"type\":\"samples\",\"alg\":\"%s\",\"op\":\"%s%s-%s\",\"msg_len\":null,\"failures\":%zu,", cfg->alg,
	       names[cfg->proto], cfg->retry ? "-retry" : "", what, failures);
	sample_print(stdout, set);
	printf("}\n");
}

static void run_client(const config *cfg) {
	sample_set handshakes = {0}, first_bytes = {0};
	size_t failures = 0;
	BIO *in = BIO_new_file(cfg->root_file, "r");
	X509 *root = in != NULL ? PEM_read_bio_X509(in, NULL, NULL, NULL) : NULL;
	SSL_CTX *ctx = root != NULL ? client_ctx_new(cfg->proto, root, cfg->group, cfg->sigalg) : NULL;
	BIO_free(in);
	if (ctx == NULL) {
		die_ssl("cannot configure the client");
	}
	signal(SIGPIPE, SIG_IGN);
	uint64_t started = measure_ns();
	// Failed attempts count towards the limits, or a broken setup would never end.
	for (size_t i = 0; i == 0 || keep_going(&cfg->lim, handshakes.len + failures, started); i++) {
		sample handshake = {0}, first_byte = {0};
		int ok = connect_once(cfg, ctx, &handshake.ns, &first_byte.ns);
		ERR_clear_error();
		if (handshakes.len == 0 && failures == MAX_INITIAL_FAILURES) {
			die("the first handshakes all failed or timed out");
		}
		if (i == 0) {
			continue; // warm-up
		}
		if (ok) {
			sample_push(&handshakes, handshake);
			sample_push(&first_bytes, first_byte);
		} else {
			failures++;
		}
	}
	if (handshakes.len == 0) {
		die("every handshake failed");
	}
	printf("{\"type\":\"info\",\"counter\":\"none\"}\n");
	print_result(cfg, "handshake", failures, &handshakes);
	print_result(cfg, "first-byte", failures, &first_bytes);
	SSL_CTX_free(ctx);
	X509_free(root);
	sample_free(&handshakes);
	sample_free(&first_bytes);
}

static void *run(void *arg) {
	config *cfg = arg;
	cfg->status = EXIT_FAILURE;
	if (cfg->cpu >= 0 && pin_to_cpu(cfg->cpu) != 0) {
		die("cannot pin to the requested CPU");
	}
	if (pki_init(cfg->provider_dir) != 0) {
		die_ssl("cannot load oqs-provider");
	}
	if (cfg->is_server) {
		run_server(cfg);
	} else {
		run_client(cfg);
	}
	pki_cleanup();
	cfg->status = EXIT_SUCCESS;
	return NULL;
}

static void usage(void) {
	fprintf(stderr, "usage: bench_net server|client --provider DIR --alg LABEL --sigalg NAME --root FILE [options]\n"
	                "  --key SPEC          server: OpenSSL key type, e.g. faest128f, EC:P-256 or RSA:2048\n"
	                "  --proto NAME        tls, dtls or quic (default tls)\n"
	                "  --retry             QUIC Retry or DTLS cookie exchange; give it to both sides\n"
	                "  --group NAME        key exchange (default X25519MLKEM768)\n"
	                "  --address IP        server address (default 127.0.0.1)\n"
	                "  --port N            server port (default 4433)\n"
	                "  --max-iters N       client: handshakes (default 1000)\n"
	                "  --min-iters N       client: handshakes even when over budget (default 10)\n"
	                "  --budget SECONDS    client: time budget (default 1)\n"
	                "  --cpu N             pin to this CPU\n");
	exit(EXIT_FAILURE);
}

int main(int argc, char **argv) {
	static const struct option options[] = {
	    {"provider", required_argument, NULL, 'P'},
	    {"alg", required_argument, NULL, 'a'},
	    {"key", required_argument, NULL, 'K'},
	    {"sigalg", required_argument, NULL, 's'},
	    {"group", required_argument, NULL, 'g'},
	    {"root", required_argument, NULL, 'r'},
	    {"proto", required_argument, NULL, 'o'},
	    {"retry", no_argument, NULL, 'R'},
	    {"address", required_argument, NULL, 'A'},
	    {"port", required_argument, NULL, 'O'},
	    {"max-iters", required_argument, NULL, 'n'},
	    {"min-iters", required_argument, NULL, 'm'},
	    {"budget", required_argument, NULL, 't'},
	    {"cpu", required_argument, NULL, 'p'},
	    {NULL, 0, NULL, 0},
	};
	config cfg = {
	    .group = "X25519MLKEM768",
	    .address = "127.0.0.1",
	    .port = 4433,
	    .proto = PROTO_TLS,
	    .lim = {.max_iters = 1000, .min_iters = 10, .budget_s = 1.0},
	    .cpu = -1,
	};
	if (argc < 2 || (strcmp(argv[1], "server") != 0 && strcmp(argv[1], "client") != 0)) {
		usage();
	}
	cfg.is_server = strcmp(argv[1], "server") == 0;
	optind = 2;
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
		case 'r':
			cfg.root_file = optarg;
			break;
		case 'o':
			if (protocol_parse(optarg, &cfg.proto) != 0) {
				usage();
			}
			break;
		case 'R':
			cfg.retry = 1;
			break;
		case 'A':
			cfg.address = optarg;
			break;
		case 'O':
			cfg.port = (int)parse_size(optarg);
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
		case 'p':
			cfg.cpu = (int)parse_size(optarg);
			break;
		default:
			usage();
		}
	}
	if (cfg.provider_dir == NULL || cfg.alg == NULL || cfg.sigalg == NULL || cfg.root_file == NULL ||
	    (cfg.is_server && cfg.spec == NULL) || (cfg.proto == PROTO_TLS && cfg.retry) || optind != argc ||
	    cfg.lim.min_iters == 0 || cfg.lim.max_iters < cfg.lim.min_iters) {
		usage();
	}
	run_with_large_stack(run, &cfg);
	return cfg.status;
}
