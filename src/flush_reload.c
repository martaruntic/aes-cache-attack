#define _GNU_SOURCE
#include "flush_reload.h"

#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <x86intrin.h>

void fr_flush(const void *addr)
{
    _mm_clflush(addr);
    _mm_mfence();
}

uint64_t fr_probe(const void *addr)
{
    unsigned int aux;
    uint64_t start, end;

    // lfence keeps the load from moving outside the timed window
    _mm_mfence();
    _mm_lfence();
    start = __rdtscp(&aux);
    _mm_lfence();
    (void)*(const volatile uint8_t *)addr;
    _mm_lfence();
    end = __rdtscp(&aux);
    _mm_lfence();

    return end - start;
}

#define CALIBRATION_ROUNDS 20000

static uint8_t calibration_line[4 * CACHE_LINE_SIZE] __attribute__((aligned(CACHE_LINE_SIZE)));

struct helper_state {
    const void *addr;
    int cpu;
    atomic_int request;   // 1: please touch the line, 0: done
    atomic_int stop;
};

static void *helper_thread(void *arg)
{
    struct helper_state *st = arg;

    if (st->cpu >= 0) {
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(st->cpu, &set);
        pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
    }

    while (!atomic_load(&st->stop)) {
        if (atomic_load(&st->request)) {
            (void)*(const volatile uint8_t *)st->addr;
            _mm_mfence();
            atomic_store(&st->request, 0);
        }
    }
    return NULL;
}

static int compare_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

int fr_calibrate(fr_calibration *cal, int helper_cpu)
{
    uint64_t *hits = malloc(CALIBRATION_ROUNDS * sizeof(uint64_t));
    uint64_t *misses = malloc(CALIBRATION_ROUNDS * sizeof(uint64_t));
    const void *line = &calibration_line[CACHE_LINE_SIZE];
    struct helper_state st = { .addr = line, .cpu = helper_cpu };
    pthread_t thread;

    if (!hits || !misses)
        return -1;

    calibration_line[CACHE_LINE_SIZE] = 1;

    // Victim on the same CPU: a helper thread there would only get to run
    // when we give up the CPU, so measure the hit case directly instead.
    int same_cpu = helper_cpu >= 0 && helper_cpu == sched_getcpu();

    if (!same_cpu && pthread_create(&thread, NULL, helper_thread, &st) != 0)
        return -1;

    for (int i = 0; i < CALIBRATION_ROUNDS; i++) {
        // Hit: flushed, then loaded again (by the helper on the victim's
        // CPU, or by us when the victim shares our CPU)
        fr_flush(line);
        if (same_cpu) {
            (void)*(const volatile uint8_t *)line;
        } else {
            atomic_store(&st.request, 1);
            while (atomic_load(&st.request))
                ;
        }
        hits[i] = fr_probe(line);

        // Miss: flushed and nobody touches it
        fr_flush(line);
        misses[i] = fr_probe(line);
    }

    if (!same_cpu) {
        atomic_store(&st.stop, 1);
        pthread_join(thread, NULL);
    }

    qsort(hits, CALIBRATION_ROUNDS, sizeof(uint64_t), compare_u64);
    qsort(misses, CALIBRATION_ROUNDS, sizeof(uint64_t), compare_u64);

    cal->hit_median = hits[CALIBRATION_ROUNDS / 2];
    cal->miss_median = misses[CALIBRATION_ROUNDS / 2];

    // Between the slowest normal hit and the fastest normal miss. Using
    // percentiles instead of min/max so a few interrupted measurements
    // don't move the threshold.
    uint64_t slow_hit = hits[CALIBRATION_ROUNDS * 95 / 100];
    uint64_t fast_miss = misses[CALIBRATION_ROUNDS * 5 / 100];
    if (slow_hit < fast_miss)
        cal->threshold = (slow_hit + fast_miss) / 2;
    else
        cal->threshold = (cal->hit_median + cal->miss_median) / 2;

    free(hits);
    free(misses);
    return 0;
}
