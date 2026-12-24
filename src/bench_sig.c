// SPDX-License-Identifier: Apache-2.0
//
// Times keygen, sign and verify of one signature algorithm and prints every
// sample as JSON, one object per line. Statistics are computed elsewhere.

#include <getopt.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include "backend.h"
#include "cli.h"
#include "measure.h"

enum {
	MAX_LENGTHS = 16,
	POOL = 8, // signatures kept per key for verification
};

typedef struct {
	const backend *be;
	const char *alg;
	size_t lengths[MAX_LENGTHS];
	size_t n_lengths;
	limits lim;
	size_t keys;
	counter_kind counter;
	int cpu;
	int status;
} config;

typedef struct {
	uint8_t *sig;
	size_t sig_len;
	uint64_t msg_id;
} signed_msg;

// Every message is distinct in its first bytes, which is enough to change the
// digest and hence the signer's whole execution, without refilling megabytes.
static void set_message(uint8_t *msg, size_t len, uint64_t id) {
	memcpy(msg, &id, len < sizeof(id) ? len : sizeof(id));
}

static void print_result(const config *cfg, const char *op, size_t msg_len, size_t sig_min, size_t sig_max,
                         const sample_set *set) {
	printf("{\"type\":\"samples\",\"alg\":\"%s\",\"op\":\"%s\",\"msg_len\":", cfg->alg, op);
	if (strcmp(op, "keygen") == 0) {
		printf("null,");
	} else {
		printf("%zu,\"sig_len_min\":%zu,\"sig_len_max\":%zu,", msg_len, sig_min, sig_max);
	}
	sample_print(stdout, set);
	printf("}\n");
}

static void bench_keygen(const config *cfg, void **keys) {
	const backend *be = cfg->be;
	sample_set set = {0};
	size_t done = 0;
	uint64_t started = measure_ns();
	// The first key pair is a warm-up. The last cfg->keys pairs are kept.
	for (size_t i = 0; i == 0 || keep_going(&cfg->lim, done, started); i++) {
		sample s;
		void *key = be->key_new();
		if (key == NULL) {
			die("key allocation failed");
		}
		measure_start(&s);
		int rc = be->keygen(key);
		measure_stop(&s);
		if (rc != 0) {
			die("key generation failed");
		}
		if (i > 0) {
			sample_push(&set, s);
			done++;
		}
		be->key_free(keys[i % cfg->keys]);
		keys[i % cfg->keys] = key;
	}
	print_result(cfg, "keygen", 0, 0, 0, &set);
	sample_free(&set);
}

static void bench_message_length(const config *cfg, void **keys, size_t msg_len) {
	const backend *be = cfg->be;
	const size_t max_sig = be->max_signature_len();
	const limits per_key = {
	    .max_iters = (cfg->lim.max_iters + cfg->keys - 1) / cfg->keys,
	    .min_iters = (cfg->lim.min_iters + cfg->keys - 1) / cfg->keys,
	    .budget_s = cfg->lim.budget_s / (double)cfg->keys,
	};
	sample_set signs = {0}, verifies = {0};
	size_t sig_min = SIZE_MAX, sig_max = 0;
	uint64_t msg_id = 0;
	uint8_t *msg = xmalloc(msg_len);
	uint8_t *sig = xmalloc(max_sig);
	signed_msg pool[POOL];

	for (size_t i = 0; i < msg_len; i++) {
		msg[i] = (uint8_t)(i * 131 + 17);
	}
	memset(sig, 0, max_sig);
	for (size_t i = 0; i < POOL; i++) {
		pool[i].sig = xmalloc(max_sig);
	}

	// One key at a time, so caches hold the key in use as they would in a server.
	// The first operation with each key is a warm-up.
	for (size_t k = 0; k < cfg->keys; k++) {
		size_t done = 0, pooled = 0;
		uint64_t started = measure_ns();
		for (size_t i = 0; i == 0 || keep_going(&per_key, done, started); i++) {
			sample s;
			size_t sig_len = max_sig;
			set_message(msg, msg_len, ++msg_id);
			measure_start(&s);
			int rc = be->sign(keys[k], sig, &sig_len, msg, msg_len);
			measure_stop(&s);
			if (rc != 0) {
				die("signing failed");
			}
			if (i > 0) {
				sample_push(&signs, s);
				done++;
			}
			sig_min = sig_len < sig_min ? sig_len : sig_min;
			sig_max = sig_len > sig_max ? sig_len : sig_max;
			signed_msg *slot = &pool[i % POOL];
			memcpy(slot->sig, sig, sig_len);
			slot->sig_len = sig_len;
			slot->msg_id = msg_id;
			pooled = i + 1 < POOL ? i + 1 : POOL;
		}

		done = 0;
		started = measure_ns();
		for (size_t i = 0; i == 0 || keep_going(&per_key, done, started); i++) {
			sample s;
			const signed_msg *slot = &pool[i % pooled];
			set_message(msg, msg_len, slot->msg_id);
			measure_start(&s);
			int rc = be->verify(keys[k], slot->sig, slot->sig_len, msg, msg_len);
			measure_stop(&s);
			if (rc != 0) {
				die("a valid signature was rejected");
			}
			if (i > 0) {
				sample_push(&verifies, s);
				done++;
			}
		}

		// A benchmark of a verifier that accepts everything would be worthless.
		if (msg_len > 0) {
			set_message(msg, msg_len, pool[0].msg_id);
			msg[msg_len - 1] ^= 1;
			if (be->verify(keys[k], pool[0].sig, pool[0].sig_len, msg, msg_len) == 0) {
				die("a signature on a modified message was accepted");
			}
			msg[msg_len - 1] ^= 1;
		}
	}
	print_result(cfg, "sign", msg_len, sig_min, sig_max, &signs);
	print_result(cfg, "verify", msg_len, sig_min, sig_max, &verifies);

	for (size_t i = 0; i < POOL; i++) {
		free(pool[i].sig);
	}
	free(sig);
	free(msg);
	sample_free(&signs);
	sample_free(&verifies);
}

static void *run(void *arg) {
	config *cfg = arg;
	cfg->status = EXIT_FAILURE;
	if (cfg->cpu >= 0 && pin_to_cpu(cfg->cpu) != 0) {
		fprintf(stderr, "bench_sig: cannot pin to CPU %d\n", cfg->cpu);
		return NULL;
	}
	if (measure_init(cfg->counter) != 0) {
		fprintf(stderr, "bench_sig: requested cycle counter is unavailable\n");
		return NULL;
	}
	if (cfg->be->open(cfg->alg) != 0) {
		fprintf(stderr, "bench_sig: %s is not available in this build\n", cfg->alg);
		return NULL;
	}
	sample overhead = measure_overhead();
	printf("{\"type\":\"info\",\"counter\":\"%s\",\"overhead_ns\":%" PRIu64 ",\"overhead_cycles\":%" PRIu64 "}\n",
	       measure_counter_name(), overhead.ns, overhead.cycles);

	void **keys = xmalloc(cfg->keys * sizeof(*keys));
	for (size_t i = 0; i < cfg->keys; i++) {
		keys[i] = NULL;
	}
	bench_keygen(cfg, keys);
	for (size_t i = 0; i < cfg->n_lengths; i++) {
		bench_message_length(cfg, keys, cfg->lengths[i]);
	}
	for (size_t i = 0; i < cfg->keys; i++) {
		cfg->be->key_free(keys[i]);
	}
	free(keys);
	cfg->be->close();
	measure_cleanup();
	cfg->status = EXIT_SUCCESS;
	return NULL;
}

static void usage(void) {
	fprintf(stderr, "usage: bench_sig --backend liboqs|openssl --alg NAME [options]\n"
	                "  --lengths N,N,...   message lengths in bytes (default 59)\n"
	                "  --max-iters N       samples per operation (default 1000)\n"
	                "  --min-iters N       samples taken even when over budget (default 10)\n"
	                "  --budget SECONDS    time budget per operation (default 1)\n"
	                "  --keys N            key pairs to sign with (default 8)\n"
	                "  --counter KIND      auto, perf, tsc or none (default auto)\n"
	                "  --cpu N             pin to this CPU\n");
	exit(EXIT_FAILURE);
}

int main(int argc, char **argv) {
	static const struct option options[] = {
	    {"backend", required_argument, NULL, 'b'},   {"alg", required_argument, NULL, 'a'},
	    {"lengths", required_argument, NULL, 'l'},   {"max-iters", required_argument, NULL, 'n'},
	    {"min-iters", required_argument, NULL, 'm'}, {"budget", required_argument, NULL, 't'},
	    {"keys", required_argument, NULL, 'k'},      {"counter", required_argument, NULL, 'c'},
	    {"cpu", required_argument, NULL, 'p'},       {NULL, 0, NULL, 0},
	};
	config cfg = {
	    .lengths = {59},
	    .n_lengths = 1,
	    .lim = {.max_iters = 1000, .min_iters = 10, .budget_s = 1.0},
	    .keys = 8,
	    .counter = COUNTER_AUTO,
	    .cpu = -1,
	};
	int opt;
	while ((opt = getopt_long(argc, argv, "", options, NULL)) != -1) {
		switch (opt) {
		case 'b':
			if (strcmp(optarg, "liboqs") == 0) {
				cfg.be = &backend_liboqs;
			} else if (strcmp(optarg, "openssl") == 0) {
				cfg.be = &backend_openssl;
			} else {
				usage();
			}
			break;
		case 'a':
			cfg.alg = optarg;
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
		case 'k':
			cfg.keys = parse_size(optarg);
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
	if (cfg.be == NULL || cfg.alg == NULL || optind != argc || cfg.keys == 0 || cfg.lim.min_iters == 0 ||
	    cfg.lim.max_iters < cfg.lim.min_iters || cfg.lim.min_iters < cfg.keys) {
		usage();
	}

	run_with_large_stack(run, &cfg);
	return cfg.status;
}
