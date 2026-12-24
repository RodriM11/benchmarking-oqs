// SPDX-License-Identifier: Apache-2.0
#ifndef MEASURE_H
#define MEASURE_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

// What the cycle column of a sample means. TSC ticks are reference cycles: they
// advance at a constant rate whatever frequency the core is running at.
typedef enum { COUNTER_AUTO, COUNTER_PERF, COUNTER_TSC, COUNTER_NONE } counter_kind;

typedef struct {
	uint64_t ns;
	uint64_t cycles;
} sample;

typedef struct {
	sample *data;
	size_t len;
	size_t cap;
} sample_set;

// Selects the counter for this thread. Returns -1 if an explicitly requested
// counter is unavailable; COUNTER_AUTO always succeeds.
int measure_init(counter_kind requested);
void measure_cleanup(void);
const char *measure_counter_name(void);

uint64_t measure_ns(void);
void measure_start(sample *s);
void measure_stop(sample *s);

// Median cost of an empty start/stop pair, for reporting only: it is never
// subtracted from results.
sample measure_overhead(void);

void sample_push(sample_set *set, sample s);
void sample_free(sample_set *set);
void sample_print(FILE *out, const sample_set *set);

int pin_to_cpu(int cpu);

#endif
