/* Written in 2018 by David Blackman and Sebastiano Vigna (vigna@acm.org)
 * xoshiro256** 1.0: https://prng.di.unimi.it/xoshiro256starstar.c
 * Snapshot SHA-256:
 * 413bfcae1a0c9a0dc03f7de6c78106a67361dcce4dae15eef3195014d1dbe9ce
 *
 * SplitMix64 written in 2015 by Sebastiano Vigna (vigna@acm.org)
 * https://prng.di.unimi.it/splitmix64.c
 * Snapshot SHA-256:
 * 071795a8e29978a5cbd7015ce8f7d772e7ab4631e574e9102b748fe99105ff3d
 * Both snapshots fetched 2026-10-16. Both carry the following full license:
 *
 * To the extent possible under law, the author has dedicated all copyright
 * and related and neighboring rights to this software to the public domain
 * worldwide.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR
 * IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 * Adapted: pass local state explicitly instead of using upstream globals;
 * omit jump functions. Seed four xoshiro words with SplitMix64 as upstream
 * recommends, run 8..15 outputs, and fold them into a uint64_t.
 *
 * Lift target: oss_xoshiro256ss_target.
 */
#include <stdint.h>
#include <stdio.h>

static uint64_t rotl64(uint64_t x, int k) {
    return (x << k) | (x >> (64 - k));
}

static uint64_t splitmix64_next(uint64_t *x) {
    uint64_t z = (*x += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static uint64_t xoshiro256ss_next(uint64_t s[4]) {
    const uint64_t result = rotl64(s[1] * 5, 7) * 9;
    const uint64_t t = s[1] << 17;
    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = rotl64(s[3], 45);
    return result;
}

__declspec(noinline)
uint64_t oss_xoshiro256ss_target(uint64_t x) {
    uint64_t state[4];
    uint64_t seed = x;
    uint64_t folded = 0;
    for (int i = 0; i < 4; ++i) {
        state[i] = splitmix64_next(&seed);
    }
    for (uint64_t i = 0; i < 8 + (x & 7); ++i) {
        folded = rotl64(folded, 11) ^ xoshiro256ss_next(state);
    }
    return folded;
}

int main(void) {
    uint64_t seed = 0;
    uint64_t state[4];
    static const uint64_t splitmix_expected[4] = {
        0xe220a8397b1dcdafULL, 0x6e789e6aa1b965f4ULL,
        0x06c45d188009454fULL, 0xf88bb8a8724c81ecULL
    };
    /* Reference recurrence with initial state {1, 2, 3, 4}. */
    static const uint64_t xoshiro_expected[3] = {
        11520ULL, 0ULL, 1509978240ULL
    };
    for (int i = 0; i < 4; ++i) {
        if (splitmix64_next(&seed) != splitmix_expected[i]) {
            puts("xoshiro256ss: SplitMix64 vector mismatch");
            return 1;
        }
        state[i] = (uint64_t)i + 1;
    }
    for (int i = 0; i < 3; ++i) {
        if (xoshiro256ss_next(state) != xoshiro_expected[i]) {
            puts("xoshiro256ss: reference sequence mismatch");
            return 1;
        }
    }
    printf("oss_xoshiro256ss(5)=%016llx\n",
           (unsigned long long)oss_xoshiro256ss_target(5));
    return 0;
}
