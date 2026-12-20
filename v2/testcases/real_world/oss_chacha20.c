/*
chacha-ref.c version 20080118
D. J. Bernstein
Public domain.

Upstream (version 20080118):
https://cr.yp.to/streamciphers/timings/estreambench/submissions/salsa20/chacha8/ref/chacha.c

Adapted: retain the scalar quarter-round/block core, use 20 rather than 8
rounds, replace eSTREAM types/macros with stdint types, and return words.
The caller supplies the RFC 8439 32-bit counter/96-bit nonce layout instead
of the original 64-bit counter/64-bit nonce layout. Streaming/encryption
wrappers are omitted. The lift target derives its key, counter and nonce
from the argument, then folds all 64 output bytes into a uint64_t.
Known vector: https://www.rfc-editor.org/rfc/rfc8439#section-2.3.2

Lift target: oss_chacha20_target.
*/
#include <stdint.h>
#include <stdio.h>

#define ROTL32(v, c) (((v) << (c)) | ((v) >> (32 - (c))))
#define QUARTERROUND(a, b, c, d)                     \
    state[a] += state[b];                           \
    state[d] = ROTL32(state[d] ^ state[a], 16);      \
    state[c] += state[d];                           \
    state[b] = ROTL32(state[b] ^ state[c], 12);      \
    state[a] += state[b];                           \
    state[d] = ROTL32(state[d] ^ state[a], 8);       \
    state[c] += state[d];                           \
    state[b] = ROTL32(state[b] ^ state[c], 7)

static void chacha20_block(uint32_t output[16], const uint32_t input[16]) {
    uint32_t state[16];
    for (int i = 0; i < 16; ++i) {
        state[i] = input[i];
    }
    for (int i = 20; i > 0; i -= 2) {
        QUARTERROUND(0, 4, 8, 12);
        QUARTERROUND(1, 5, 9, 13);
        QUARTERROUND(2, 6, 10, 14);
        QUARTERROUND(3, 7, 11, 15);
        QUARTERROUND(0, 5, 10, 15);
        QUARTERROUND(1, 6, 11, 12);
        QUARTERROUND(2, 7, 8, 13);
        QUARTERROUND(3, 4, 9, 14);
    }
    for (int i = 0; i < 16; ++i) {
        output[i] = state[i] + input[i];
    }
}

__declspec(noinline)
uint64_t oss_chacha20_target(uint64_t x) {
    uint32_t input[16];
    uint32_t output[16];
    uint64_t folded = 0;
    input[0] = 0x61707865U;
    input[1] = 0x3320646eU;
    input[2] = 0x79622d32U;
    input[3] = 0x6b206574U;
    for (int i = 0; i < 8; ++i) {
        input[4 + i] = (uint32_t)(x >> ((i & 1) * 32)) ^
                       (0x03020100U + (uint32_t)i * 0x04040404U);
    }
    input[12] = (uint32_t)x;
    input[13] = (uint32_t)(x >> 32);
    input[14] = (uint32_t)(x * 0x9e3779b9U);
    input[15] = (uint32_t)(x ^ 0xa5a5a5a5U);
    chacha20_block(output, input);
    for (int i = 0; i < 16; i += 2) {
        uint64_t word = (uint64_t)output[i] | ((uint64_t)output[i + 1] << 32);
        folded = ((folded << 7) | (folded >> 57)) ^ word;
    }
    return folded;
}

int main(void) {
    uint32_t input[16];
    uint32_t output[16];
    static const uint32_t expected[16] = {
        0xe4e7f110U, 0x15593bd1U, 0x1fdd0f50U, 0xc47120a3U,
        0xc7f4d1c7U, 0x0368c033U, 0x9aaa2204U, 0x4e6cd4c3U,
        0x466482d2U, 0x09aa9f07U, 0x05d7c214U, 0xa2028bd9U,
        0xd19c12b5U, 0xb94e16deU, 0xe883d0cbU, 0x4e3c50a2U
    };
    input[0] = 0x61707865U;
    input[1] = 0x3320646eU;
    input[2] = 0x79622d32U;
    input[3] = 0x6b206574U;
    for (int i = 0; i < 8; ++i) {
        input[4 + i] = 0x03020100U + (uint32_t)i * 0x04040404U;
    }
    input[12] = 1;
    input[13] = 0x09000000U;
    input[14] = 0x4a000000U;
    input[15] = 0;
    chacha20_block(output, input);
    for (int i = 0; i < 16; ++i) {
        if (output[i] != expected[i]) {
            puts("chacha20: RFC 8439 block vector mismatch");
            return 1;
        }
    }
    printf("oss_chacha20(5)=%016llx\n", (unsigned long long)oss_chacha20_target(5));
    return 0;
}
