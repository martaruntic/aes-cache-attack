// Mala samostalna provera Flush+Reload merenja.
//
// Za istu keš liniju poredi dva slučaja:
//   hit  - liniju prvo pročitamo (dovedemo u keš), pa izmerimo reload
//   miss - liniju izbacimo iz keša (flush), pa izmerimo reload
// Na pravom procesoru je hit bitno brži od miss-a. Ta razlika je ceo
// osnov napada: po vremenu reload-a znamo da li je neko koristio liniju.

#include "flush_reload.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define ROUNDS 100000

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

int main(void)
{
    static unsigned char buf[4096] __attribute__((aligned(CACHE_LINE_SIZE)));
    const void *line = &buf[1024];
    uint64_t *hit = malloc(ROUNDS * sizeof(uint64_t));
    uint64_t *miss = malloc(ROUNDS * sizeof(uint64_t));

    if (!hit || !miss)
        return 1;
    *(volatile unsigned char *)line = 1;

    for (int i = 0; i < ROUNDS; i++) {
        (void)*(volatile unsigned char *)line;   // u kesu
        hit[i] = fr_probe(line);
        fr_flush(line);                           // izbaceno
        miss[i] = fr_probe(line);
    }

    qsort(hit, ROUNDS, sizeof(uint64_t), cmp_u64);
    qsort(miss, ROUNDS, sizeof(uint64_t), cmp_u64);

    uint64_t h = hit[ROUNDS / 2], m = miss[ROUNDS / 2];
    printf("u kesu (hit)    : %lu ciklusa (medijana)\n", (unsigned long)h);
    printf("izbaceno (miss) : %lu ciklusa (medijana)\n", (unsigned long)m);
    printf("prag            : ~%lu ciklusa\n", (unsigned long)((h + m) / 2));
    printf("\nReload ispod praga => linija je bila u kesu (neko ju je koristio).\n");

    free(hit);
    free(miss);
    return 0;
}
