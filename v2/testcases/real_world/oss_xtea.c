/* Altered standalone version of LibTomCrypt 1.18.2's XTEA implementation.
 * LibTomCrypt, modular cryptographic library -- Tom St Denis
 *
 * LibTomCrypt is a library that provides various cryptographic
 * algorithms in a highly modular and flexible manner.
 *
 * The library is free for all purposes without any express
 * guarantee it works.
 *
 * Upstream source and license (pinned):
 * https://github.com/libtom/libtomcrypt/blob/7e7eb695d581782f04b24dc444cbfde86af59853/src/ciphers/xtea.c
 * https://github.com/libtom/libtomcrypt/blob/7e7eb695d581782f04b24dc444cbfde86af59853/LICENSE
 * Selected upstream license #1, in full:
 *
 * LibTomCrypt is public domain.  As should all quality software be.
 *
 * Tom St Denis
 *
 * Adaptations: uint32_t words replace LOAD32H/STORE32H byte interfaces;
 * retain the 32-round A/B key schedule, collapse the four-round unrolling,
 * and omit framework descriptors, argument checks, and stack clearing.
 * Word order matches upstream's big-endian vectors. The target encrypts
 * one to four input-derived blocks and folds the ciphertext words.
 * Lift target: oss_xtea_target.
 */
#include <stdint.h>
#include <stdio.h>

static void xtea_setup_words(const uint32_t key[4], uint32_t a[32], uint32_t b[32]) {
    uint32_t sum = 0;
    for (uint32_t r = 0; r < 32; ++r) {
        a[r] = sum + key[sum & 3];
        sum += UINT32_C(0x9e3779b9);
        b[r] = sum + key[(sum >> 11) & 3];
    }
}

static void xtea_encrypt_words(uint32_t block[2], const uint32_t a[32],
                               const uint32_t b[32]) {
    uint32_t y = block[0];
    uint32_t z = block[1];
    for (uint32_t r = 0; r < 32; ++r) {
        y += (((z << 4) ^ (z >> 5)) + z) ^ a[r];
        z += (((y << 4) ^ (y >> 5)) + y) ^ b[r];
    }
    block[0] = y;
    block[1] = z;
}

static void xtea_decrypt_words(uint32_t block[2], const uint32_t a[32],
                               const uint32_t b[32]) {
    uint32_t y = block[0];
    uint32_t z = block[1];
    for (int r = 31; r >= 0; --r) {
        z -= (((y << 4) ^ (y >> 5)) + y) ^ b[r];
        y -= (((z << 4) ^ (z >> 5)) + z) ^ a[r];
    }
    block[0] = y;
    block[1] = z;
}

__declspec(noinline)
uint64_t oss_xtea_target(uint64_t x) {
    uint32_t key[4];
    uint32_t a[32];
    uint32_t b[32];
    uint64_t folded = 0;
    for (uint32_t i = 0; i < 4; ++i) {
        key[i] = (uint32_t)(x >> ((i & 1) * 32)) ^
                 (UINT32_C(0x9e3779b9) * (i + 1));
    }
    xtea_setup_words(key, a, b);
    for (uint32_t i = 0; i < 1 + (uint32_t)(x & 3); ++i) {
        uint32_t block[2];
        block[0] = (uint32_t)x + i;
        block[1] = (uint32_t)(x >> 32) ^ (UINT32_C(0x01020304) * (i + 1));
        xtea_encrypt_words(block, a, b);
        folded = (folded << 9) | (folded >> 55);
        folded ^= ((uint64_t)block[0] << 32) | block[1];
    }
    return folded;
}

int main(void) {
    uint32_t key[4];
    uint32_t a[32];
    uint32_t b[32];
    uint32_t block[2];
    for (uint32_t i = 0; i < 4; ++i) {
        key[i] = 0;
    }
    for (uint32_t i = 0; i < 2; ++i) {
        block[i] = 0;
    }
    xtea_setup_words(key, a, b);
    xtea_encrypt_words(block, a, b);
    /* Upstream xtea_test's first known-answer vector. */
    if (block[0] != UINT32_C(0xdee9d4d8) || block[1] != UINT32_C(0xf7131ed9)) {
        puts("xtea: zero-key reference vector mismatch");
        return 1;
    }
    xtea_decrypt_words(block, a, b);
    if (block[0] != 0 || block[1] != 0) {
        puts("xtea: zero-key roundtrip mismatch");
        return 1;
    }
    for (uint32_t i = 0; i < 4; ++i) {
        key[i] = i + 3;
    }
    block[0] = 1;
    block[1] = 2;
    xtea_setup_words(key, a, b);
    xtea_encrypt_words(block, a, b);
    /* Upstream xtea_test's third known-answer vector. */
    if (block[0] != UINT32_C(0xb1fd5da9) || block[1] != UINT32_C(0xcc6dc9dc)) {
        puts("xtea: nonzero-key reference vector mismatch");
        return 1;
    }
    xtea_decrypt_words(block, a, b);
    if (block[0] != 1 || block[1] != 2) {
        puts("xtea: nonzero-key roundtrip mismatch");
        return 1;
    }
    printf("oss_xtea(5)=%016llx\n", (unsigned long long)oss_xtea_target(5));
    return 0;
}
