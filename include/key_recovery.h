#ifndef KEY_RECOVERY_H
#define KEY_RECOVERY_H

#include <stdint.h>

// Recovers the last round key of AES from ciphertexts and the set of Te4
// cache lines that were NOT used during each encryption.
//
// In the last round every ciphertext byte is c[j] = S[x] ^ k10[j], where x
// is a state byte and S[x] is read from Te4[x]. Te4 has 4-byte entries, so
// one 64-byte line holds 16 entries: x is in line x >> 4.
//
// For a guess g of k10[j], the entry that was read is x = S^-1[c[j] ^ g].
// If that line was NOT used in this encryption, the guess must be wrong.
// Every unused line gives a vote against all guesses that point to it.
// The right guess only gets votes from measurement errors, so after enough
// encryptions it is the one with the fewest votes. Same setting as the last
// round attack in Irazoqui et al., "Wait a minute! A fast, Cross-VM attack
// on AES" (2014).

#define TE4_LINES 16

typedef struct {
    uint32_t votes[16][256];   // votes against guess g for byte j
    uint64_t encryptions;
    uint64_t unused_lines;     // how many (encryption, line) pairs were unused
} key_recovery;

void kr_init(key_recovery *kr);

// used_lines: bit i set if Te4 line i was used (probe was a hit)
void kr_add(key_recovery *kr, const uint8_t ciphertext[16], uint16_t used_lines);

// Best guess for the last round key (fewest votes per byte)
void kr_best_key(const key_recovery *kr, uint8_t k10[16]);

// Smallest gap between the best and the second best guess over all bytes.
// A big gap means the attacker can be confident without knowing the key.
uint32_t kr_min_margin(const key_recovery *kr);

#endif
