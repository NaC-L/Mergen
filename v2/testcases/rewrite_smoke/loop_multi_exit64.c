/* LCG loop with two early returns, a break, and a fallthrough exit.
 * Lift target: loop_multi_exit64_target.
 * Goal: four distinct loop exits, each producing a differently shaped
 * result, chosen by input-dependent 64-bit state.
 */
#include <stdint.h>
#include <stdio.h>

__declspec(noinline)
uint64_t loop_multi_exit64_target(uint64_t x) {
    uint64_t v = x | 0x100u;
    uint64_t i;
    for (i = 0; i < 40u; ++i) {
        v = v * 6364136223846793005ull + 1442695040888963407ull;
        if ((v >> 60) == 0xfu) {
            return v ^ i;
        }
        if (((v >> 32) & 0xffu) == (x & 0xffu)) {
            return ~v + i;
        }
        if (i == (x & 31u) + 5u) {
            break;
        }
    }
    return v + (i << 56);
}

int main(void) {
    printf("loop_multi_exit64(2)=%llu\n", (unsigned long long)loop_multi_exit64_target(2));
    return 0;
}
