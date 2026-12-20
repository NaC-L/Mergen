/* Control-flow-flattened, step-capped Collatz walk with relative state updates.
 * Lift target: obf_cff_collatz64_target.
 * Goal: each block computes its successor as `state ^= delta`, so a
 * successor is only known relative to the current state value.  Odd/even
 * branches, the peak update, and the loop exit all go through one
 * dispatcher.  The start value is forced odd and nonzero and the walk is
 * capped at 96 steps, so every input terminates.
 */
#include <stdint.h>
#include <stdio.h>

#define S_HEAD 0x6c1du
#define S_ODD  0x2b94u
#define S_EVEN 0x71e3u
#define S_PEAK 0x0f58u
#define S_EXIT 0x5ea7u

__declspec(noinline)
uint64_t obf_cff_collatz64_target(uint64_t x) {
    uint64_t n = (x & 0xffu) | 1u;
    uint64_t peak = n;
    uint64_t steps = 0;
    unsigned state = S_HEAD;
    for (;;) {
        switch (state) {
        case S_HEAD:
            if (n == 1u || steps >= 96u) {
                state ^= S_HEAD ^ S_EXIT;
            } else if (n & 1u) {
                state ^= S_HEAD ^ S_ODD;
            } else {
                state ^= S_HEAD ^ S_EVEN;
            }
            break;
        case S_ODD:
            n = n * 3u + 1u;
            state ^= S_ODD ^ S_PEAK;
            break;
        case S_EVEN:
            n >>= 1;
            state ^= S_EVEN ^ S_PEAK;
            break;
        case S_PEAK:
            if (n > peak) {
                peak = n;
            }
            ++steps;
            state ^= S_PEAK ^ S_HEAD;
            break;
        case S_EXIT:
            return (peak << 16) ^ steps ^ (n << 40);
        default:
            return 0;
        }
    }
}

int main(void) {
    const uint64_t inputs[] = {0u, 1u, 2u, 5u, 10u, 31u, 255u, UINT64_MAX};
    for (unsigned i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {
        uint64_t n = (inputs[i] & 0xffu) | 1u;
        uint64_t peak = n;
        uint64_t steps = 0;
        while (n != 1u && steps < 96u) {
            n = (n & 1u) ? 3u * n + 1u : n / 2u;
            if (n > peak) {
                peak = n;
            }
            ++steps;
        }
        const uint64_t expected = (peak << 16) ^ steps ^ (n << 40);
        if (obf_cff_collatz64_target(inputs[i]) != expected) {
            printf("Flattened Collatz mismatch at %llu\n", (unsigned long long)inputs[i]);
            return 1;
        }
    }
    printf("Flattened Collatz: 8 reference comparisons passed\n");
    return 0;
}
