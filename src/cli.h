// SPDX-License-Identifier: Apache-2.0
//
// What the benchmark programs share: errors, sampling limits, options.
#ifndef CLI_H
#define CLI_H

#include <stddef.h>
#include <stdint.h>

#include "measure.h"

_Noreturn void die(const char *what);
void *xmalloc(size_t len);

typedef struct {
	size_t max_iters;
	size_t min_iters;
	double budget_s;
} limits;

// Sampling stops at the maximum, or once the time budget is spent and the
// minimum is met.
int keep_going(const limits *lim, size_t done, uint64_t started);

size_t parse_size(const char *text);
double parse_seconds(const char *text);
size_t parse_size_list(const char *text, size_t *out, size_t max);
counter_kind parse_counter(const char *text);

// Runs `fn` in a thread whose stack is large enough for every scheme; several
// need more than the usual 8 MiB.
void run_with_large_stack(void *(*fn)(void *), void *arg);

#endif
