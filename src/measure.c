// SPDX-License-Identifier: Apache-2.0
#if defined(__linux__)
#define _GNU_SOURCE
#endif
#include "measure.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <linux/perf_event.h>
#include <sched.h>
#include <sys/syscall.h>
#endif

static counter_kind active = COUNTER_NONE;

#if defined(__linux__)
static int perf_fd = -1;

static int perf_open(void) {
	struct perf_event_attr attr;
	memset(&attr, 0, sizeof(attr));
	attr.size = sizeof(attr);
	attr.type = PERF_TYPE_HARDWARE;
	attr.config = PERF_COUNT_HW_CPU_CYCLES;
	attr.pinned = 1;
	// User-space cycles only, which is all perf_event_paranoid=2 permits.
	attr.exclude_kernel = 1;
	attr.exclude_hv = 1;
	perf_fd = (int)syscall(SYS_perf_event_open, &attr, 0, -1, -1, 0);
	if (perf_fd < 0) {
		return -1;
	}
	// Some virtual machines accept the event but never count.
	uint64_t before = 0, after = 0;
	int ok = read(perf_fd, &before, sizeof(before)) == sizeof(before);
	for (volatile int i = 0; i < 10000; i++) {
	}
	ok = ok && read(perf_fd, &after, sizeof(after)) == sizeof(after);
	if (!ok || after <= before) {
		close(perf_fd);
		perf_fd = -1;
		return -1;
	}
	return 0;
}
#endif

static inline uint64_t cycles_begin(void) {
#if defined(__linux__)
	if (active == COUNTER_PERF) {
		uint64_t value = 0;
		if (read(perf_fd, &value, sizeof(value)) != sizeof(value)) {
			fprintf(stderr, "reading the cycle counter failed\n");
			exit(EXIT_FAILURE);
		}
		return value;
	}
#endif
#if defined(__x86_64__)
	if (active == COUNTER_TSC) {
		uint32_t lo, hi;
		__asm__ volatile("lfence\n\trdtsc\n\tlfence" : "=a"(lo), "=d"(hi) : : "memory");
		return ((uint64_t)hi << 32) | lo;
	}
#endif
	return 0;
}

static inline uint64_t cycles_end(void) {
#if defined(__x86_64__)
	if (active == COUNTER_TSC) {
		uint32_t lo, hi;
		__asm__ volatile("rdtscp\n\tlfence" : "=a"(lo), "=d"(hi) : : "rcx", "memory");
		return ((uint64_t)hi << 32) | lo;
	}
#endif
	return cycles_begin();
}

int measure_init(counter_kind requested) {
	active = COUNTER_NONE;
#if defined(__linux__)
	if ((requested == COUNTER_AUTO || requested == COUNTER_PERF) && perf_open() == 0) {
		active = COUNTER_PERF;
		return 0;
	}
#endif
#if defined(__x86_64__)
	if (requested == COUNTER_AUTO || requested == COUNTER_TSC) {
		active = COUNTER_TSC;
		return 0;
	}
#endif
	return requested == COUNTER_AUTO || requested == COUNTER_NONE ? 0 : -1;
}

void measure_cleanup(void) {
#if defined(__linux__)
	if (perf_fd >= 0) {
		close(perf_fd);
		perf_fd = -1;
	}
#endif
}

const char *measure_counter_name(void) {
	switch (active) {
	case COUNTER_PERF:
		return "core-cycles";
	case COUNTER_TSC:
		return "tsc-cycles";
	default:
		return "none";
	}
}

uint64_t measure_ns(void) {
	struct timespec ts;
#if defined(CLOCK_MONOTONIC_RAW)
	clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
#else
	clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
	return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

void measure_start(sample *s) {
	s->ns = measure_ns();
	s->cycles = cycles_begin();
}

void measure_stop(sample *s) {
	uint64_t cycles = cycles_end();
	uint64_t ns = measure_ns();
	s->cycles = cycles - s->cycles;
	s->ns = ns - s->ns;
}

static int compare_u64(const void *a, const void *b) {
	uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
	return (x > y) - (x < y);
}

sample measure_overhead(void) {
	enum { RUNS = 1001 };
	uint64_t ns[RUNS], cycles[RUNS];
	for (int i = 0; i < RUNS; i++) {
		sample s;
		measure_start(&s);
		measure_stop(&s);
		ns[i] = s.ns;
		cycles[i] = s.cycles;
	}
	qsort(ns, RUNS, sizeof(ns[0]), compare_u64);
	qsort(cycles, RUNS, sizeof(cycles[0]), compare_u64);
	sample median = {ns[RUNS / 2], cycles[RUNS / 2]};
	return median;
}

void sample_push(sample_set *set, sample s) {
	if (set->len == set->cap) {
		size_t cap = set->cap ? 2 * set->cap : 256;
		sample *data = realloc(set->data, cap * sizeof(*data));
		if (data == NULL) {
			fprintf(stderr, "out of memory\n");
			exit(EXIT_FAILURE);
		}
		set->data = data;
		set->cap = cap;
	}
	set->data[set->len++] = s;
}

void sample_free(sample_set *set) {
	free(set->data);
	memset(set, 0, sizeof(*set));
}

void sample_print(FILE *out, const sample_set *set) {
	fprintf(out, "\"ns\":[");
	for (size_t i = 0; i < set->len; i++) {
		fprintf(out, "%s%" PRIu64, i ? "," : "", set->data[i].ns);
	}
	fprintf(out, "],\"cycles\":[");
	for (size_t i = 0; active != COUNTER_NONE && i < set->len; i++) {
		fprintf(out, "%s%" PRIu64, i ? "," : "", set->data[i].cycles);
	}
	fprintf(out, "]");
}

int pin_to_cpu(int cpu) {
#if defined(__linux__)
	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	return sched_setaffinity(0, sizeof(set), &set);
#else
	(void)cpu;
	return -1;
#endif
}
