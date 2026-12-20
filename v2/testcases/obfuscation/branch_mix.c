/* In-house unsigned arithmetic/branch workload. This source is intentionally
 * plain: the separate OLLVM compiler generates all obfuscation.
 * Lift target: branch_mix_target.
 */
#include <stdint.h>
#include <stdio.h>

__declspec(noinline)
uint64_t branch_mix_target(uint64_t x) {
    uint64_t value = x ^ UINT64_C(0x243f6a8885a308d3);
    for (unsigned i = 0; i < 4; ++i) {
        if ((x >> i) & 1) {
            value = (value + UINT64_C(0x9e3779b97f4a7c15)) ^ (value >> 11);
        } else {
            value = (value ^ (value << 7)) + UINT64_C(0x165667b19e3779f9);
        }
        if (value & 0x100) {
            value = (value << 13) | (value >> 51);
        } else {
            value ^= UINT64_C(0xa5a5a5a55a5a5a5a);
        }
    }
    return value;
}

/* Different expression structure from the target, used only by native main. */
static uint64_t reference(uint64_t x) {
    uint64_t value = x ^ UINT64_C(0x243f6a8885a308d3);
    for (unsigned bit = 1; bit != 16; bit *= 2) {
        const uint64_t old = value;
        value = (x & bit)
            ? ((old + UINT64_C(0x9e3779b97f4a7c15)) ^ (old / 2048))
            : ((old ^ (old * 128)) + UINT64_C(0x165667b19e3779f9));
        value = (value & 256)
            ? (value * 8192 + value / UINT64_C(0x8000000000000))
            : (value ^ UINT64_C(0xa5a5a5a55a5a5a5a));
    }
    return value;
}

int main(void) {
    static const uint64_t inputs[] = {0, 1, 2, 5, 10, 31, UINT64_MAX};
    for (unsigned i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {
        if (branch_mix_target(inputs[i]) != reference(inputs[i])) {
            puts("branch_mix: unsigned reference mismatch");
            return 1;
        }
    }
    printf("branch_mix(5)=%016llx\n", (unsigned long long)branch_mix_target(5));
    return 0;
}
