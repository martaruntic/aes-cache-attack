#ifndef AES_H
#define AES_H

#include <stdint.h>

// Common interface of all three AES-128 implementations in this repo:
//
//   libaes_ttable.so   T-table AES (vulnerable to cache attacks)
//   libaes_preload.so  same code, but the last round table is fully loaded
//                      into the cache before it is used (countermeasure)
//   libaes_ni.so       AES-NI instructions, no tables at all
//
// The victim loads one of them with dlopen, so the attack can be run
// against each implementation without changing the victim.

#define AES_BLOCK_SIZE 16
#define AES128_KEY_SIZE 16

typedef struct {
    // 11 round keys. The T-table code uses them as 44 32-bit words,
    // the AES-NI code as 11 128-bit registers.
    uint8_t round_keys[176] __attribute__((aligned(16)));
} aes128_ctx;

void aes128_set_key(aes128_ctx *ctx, const uint8_t key[AES128_KEY_SIZE]);
void aes128_encrypt(const aes128_ctx *ctx, const uint8_t in[AES_BLOCK_SIZE],
                    uint8_t out[AES_BLOCK_SIZE]);

// Name of the implementation, printed by the victim and the tests
const char *aes128_impl_name(void);

#endif
