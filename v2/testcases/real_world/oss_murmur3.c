/* MurmurHash3 was written by Austin Appleby, and is placed in the public
 * domain. The author hereby disclaims copyright to this source code.
 *
 * Upstream pinned to commit 92cf3702fcfaadc84eb7bef59825a23e0cd84f56:
 * https://raw.githubusercontent.com/aappleby/smhasher/92cf3702fcfaadc84eb7bef59825a23e0cd84f56/src/MurmurHash3.cpp
 *
 * Adapted: retain only MurmurHash3_x64_128 and fmix64; replace platform
 * intrinsics and unaligned uint64_t casts with portable rotations and
 * explicit little-endian loads. Typed output replaces the void pointer.
 * The lift target fills a 48-byte input from its argument, hashes 16..47
 * bytes with an argument-derived seed, and folds both 64-bit hash words.
 *
 * Lift target: oss_murmur3_target.
 */
#include <stdint.h>
#include <stdio.h>

static uint64_t rotl64(uint64_t x, int r) {
    return (x << r) | (x >> (64 - r));
}

static uint64_t load64_le(const uint8_t *p) {
    return (uint64_t)p[0] | ((uint64_t)p[1] << 8) |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static uint64_t fmix64(uint64_t k) {
    k ^= k >> 33;
    k *= 0xff51afd7ed558ccdULL;
    k ^= k >> 33;
    k *= 0xc4ceb9fe1a85ec53ULL;
    k ^= k >> 33;
    return k;
}

static void murmur3_x64_128(const uint8_t *data, int len,
                            uint32_t seed, uint64_t out[2]) {
    const int nblocks = len / 16;
    uint64_t h1 = seed;
    uint64_t h2 = seed;
    const uint64_t c1 = 0x87c37b91114253d5ULL;
    const uint64_t c2 = 0x4cf5ad432745937fULL;
    for (int i = 0; i < nblocks; ++i) {
        uint64_t k1 = load64_le(data + i * 16);
        uint64_t k2 = load64_le(data + i * 16 + 8);
        k1 *= c1;
        k1 = rotl64(k1, 31);
        k1 *= c2;
        h1 ^= k1;
        h1 = rotl64(h1, 27);
        h1 += h2;
        h1 = h1 * 5 + 0x52dce729;
        k2 *= c2;
        k2 = rotl64(k2, 33);
        k2 *= c1;
        h2 ^= k2;
        h2 = rotl64(h2, 31);
        h2 += h1;
        h2 = h2 * 5 + 0x38495ab5;
    }
    const uint8_t *tail = data + nblocks * 16;
    uint64_t k1 = 0;
    uint64_t k2 = 0;
    switch (len & 15) {
    case 15: k2 ^= (uint64_t)tail[14] << 48; /* FALLTHRU */
    case 14: k2 ^= (uint64_t)tail[13] << 40; /* FALLTHRU */
    case 13: k2 ^= (uint64_t)tail[12] << 32; /* FALLTHRU */
    case 12: k2 ^= (uint64_t)tail[11] << 24; /* FALLTHRU */
    case 11: k2 ^= (uint64_t)tail[10] << 16; /* FALLTHRU */
    case 10: k2 ^= (uint64_t)tail[9] << 8; /* FALLTHRU */
    case 9:
        k2 ^= (uint64_t)tail[8];
        k2 *= c2;
        k2 = rotl64(k2, 33);
        k2 *= c1;
        h2 ^= k2;
        /* FALLTHRU */
    case 8: k1 ^= (uint64_t)tail[7] << 56; /* FALLTHRU */
    case 7: k1 ^= (uint64_t)tail[6] << 48; /* FALLTHRU */
    case 6: k1 ^= (uint64_t)tail[5] << 40; /* FALLTHRU */
    case 5: k1 ^= (uint64_t)tail[4] << 32; /* FALLTHRU */
    case 4: k1 ^= (uint64_t)tail[3] << 24; /* FALLTHRU */
    case 3: k1 ^= (uint64_t)tail[2] << 16; /* FALLTHRU */
    case 2: k1 ^= (uint64_t)tail[1] << 8; /* FALLTHRU */
    case 1:
        k1 ^= (uint64_t)tail[0];
        k1 *= c1;
        k1 = rotl64(k1, 31);
        k1 *= c2;
        h1 ^= k1;
        break;
    case 0:
        break;
    }
    h1 ^= (uint64_t)len;
    h2 ^= (uint64_t)len;
    h1 += h2;
    h2 += h1;
    h1 = fmix64(h1);
    h2 = fmix64(h2);
    h1 += h2;
    h2 += h1;
    out[0] = h1;
    out[1] = h2;
}

__declspec(noinline)
uint64_t oss_murmur3_target(uint64_t x) {
    uint8_t input[48];
    uint64_t output[2];
    for (int i = 0; i < 48; ++i) {
        input[i] = (uint8_t)((x >> ((i & 7) * 8)) + (uint64_t)i * 37);
    }
    murmur3_x64_128(input, 16 + (int)(x & 31), (uint32_t)(x ^ (x >> 32)), output);
    return output[0] ^ rotl64(output[1], 17);
}

int main(void) {
    uint64_t output[2];
    const uint8_t hello[5] = {'h', 'e', 'l', 'l', 'o'};
    murmur3_x64_128(hello, 5, 0, output);
    if (output[0] != 0xcbd8a7b341bd9b02ULL || output[1] != 0x5b1e906a48ae1d19ULL) {
        puts("murmur3: hello/seed0 vector mismatch");
        return 1;
    }
    murmur3_x64_128(hello, 0, 0, output);
    if (output[0] != 0 || output[1] != 0) {
        puts("murmur3: empty/seed0 vector mismatch");
        return 1;
    }
    printf("oss_murmur3(5)=%016llx\n", (unsigned long long)oss_murmur3_target(5));
    return 0;
}
