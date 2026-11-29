#include "key_recovery.h"
#include "aes_inverse.h"

#include <string.h>

void kr_init(key_recovery *kr)
{
    memset(kr, 0, sizeof(*kr));
}

void kr_add(key_recovery *kr, const uint8_t ciphertext[16], uint16_t used_lines)
{
    kr->encryptions++;
    if (used_lines == 0xffff)
        return;   // every line was used, nothing to eliminate

    for (int j = 0; j < 16; j++) {
        for (int g = 0; g < 256; g++) {
            int line = aes_inv_sbox[ciphertext[j] ^ g] >> 4;
            if (!(used_lines & (1u << line)))
                kr->votes[j][g]++;
        }
    }

    for (int line = 0; line < TE4_LINES; line++)
        if (!(used_lines & (1u << line)))
            kr->unused_lines++;
}

static void best_two(const uint32_t votes[256], int *best, uint32_t *margin)
{
    uint32_t first = UINT32_MAX, second = UINT32_MAX;
    int first_g = 0;

    for (int g = 0; g < 256; g++) {
        if (votes[g] < first) {
            second = first;
            first = votes[g];
            first_g = g;
        } else if (votes[g] < second) {
            second = votes[g];
        }
    }
    *best = first_g;
    *margin = second - first;
}

void kr_best_key(const key_recovery *kr, uint8_t k10[16])
{
    for (int j = 0; j < 16; j++) {
        int best;
        uint32_t margin;
        best_two(kr->votes[j], &best, &margin);
        k10[j] = (uint8_t)best;
    }
}

uint32_t kr_min_margin(const key_recovery *kr)
{
    uint32_t min_margin = UINT32_MAX;

    for (int j = 0; j < 16; j++) {
        int best;
        uint32_t margin;
        best_two(kr->votes[j], &best, &margin);
        if (margin < min_margin)
            min_margin = margin;
    }
    return min_margin;
}
