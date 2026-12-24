// SPDX-License-Identifier: Apache-2.0
#include "cli.h"

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const size_t stack_bytes = (size_t)256 * 1024 * 1024;

void die(const char *what) {
	fprintf(stderr, "%s\n", what);
	exit(EXIT_FAILURE);
}

void *xmalloc(size_t len) {
	void *p = malloc(len ? len : 1);
	if (p == NULL) {
		die("out of memory");
	}
	return p;
}

int keep_going(const limits *lim, size_t done, uint64_t started) {
	if (done >= lim->max_iters) {
		return 0;
	}
	return done < lim->min_iters || (double)(measure_ns() - started) < lim->budget_s * 1e9;
}

static size_t parse_prefix(const char *text, char **end) {
	errno = 0;
	unsigned long long value = strtoull(text, end, 10);
	if (errno != 0 || *end == text || text[0] == '-') {
		die("expected a non-negative integer");
	}
	return (size_t)value;
}

size_t parse_size(const char *text) {
	char *end;
	size_t value = parse_prefix(text, &end);
	if (*end != '\0') {
		die("expected a single integer");
	}
	return value;
}

double parse_seconds(const char *text) {
	char *end;
	double value = strtod(text, &end);
	if (end == text || *end != '\0' || !(value >= 0)) {
		die("expected a number of seconds");
	}
	return value;
}

size_t parse_size_list(const char *text, size_t *out, size_t max) {
	size_t n = 0;
	for (;;) {
		char *end;
		if (n == max) {
			die("too many values in a list");
		}
		out[n++] = parse_prefix(text, &end);
		if (*end == '\0') {
			return n;
		}
		if (*end != ',') {
			die("expected a comma-separated list of integers");
		}
		text = end + 1;
	}
}

counter_kind parse_counter(const char *text) {
	static const char *const names[] = {"auto", "perf", "tsc", "none"};
	static const counter_kind kinds[] = {COUNTER_AUTO, COUNTER_PERF, COUNTER_TSC, COUNTER_NONE};
	for (size_t i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
		if (strcmp(text, names[i]) == 0) {
			return kinds[i];
		}
	}
	die("unknown cycle counter");
}

void run_with_large_stack(void *(*fn)(void *), void *arg) {
	pthread_t thread;
	pthread_attr_t attr;
	if (pthread_attr_init(&attr) != 0 || pthread_attr_setstacksize(&attr, stack_bytes) != 0 ||
	    pthread_create(&thread, &attr, fn, arg) != 0) {
		die("cannot start the benchmark thread");
	}
	pthread_join(thread, NULL);
	pthread_attr_destroy(&attr);
}
