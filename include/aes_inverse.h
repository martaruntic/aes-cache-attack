#ifndef AES_INVERSE_H
#define AES_INVERSE_H

#include <stdint.h>

extern const uint8_t aes_sbox[256];
extern const uint8_t aes_inv_sbox[256];

// The AES-128 key schedule can be run backwards: from the last round key
// (round 10) it gives the original key.
void aes128_key_from_last_round_key(const uint8_t k10[16], uint8_t key[16]);

// Forward direction, only used by the evaluation to check the result
void aes128_last_round_key(const uint8_t key[16], uint8_t k10[16]);

#endif
