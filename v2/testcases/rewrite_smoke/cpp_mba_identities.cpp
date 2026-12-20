/* Fixed-width linear mixed Boolean/arithmetic identities.
 * Lift target: cpp_mba_identities — add, subtract, XOR and OR encoded as MBA.
 * All operations are uint64_t modulo 2^64; no signed-overflow assumptions.
 * Built at /Od so the compiler does not optimize away the source expressions.
 * main checks an independent plain reference on boundary and generated inputs.
 */
#include <cstdint>
#include <cstdio>

__declspec(noinline)
uint64_t cpp_mba_identities(uint64_t x) {
    const uint64_t y = ((x << 23) | (x >> 41)) ^ 0xa0761d6478bd642full;
    const uint64_t sum = (x ^ y) + 2ull * (x & y);
    const uint64_t difference = (x ^ ~y) + 2ull * (x & ~y) + 1ull;
    const uint64_t exclusive = (x | y) - (x & y);
    const uint64_t inclusive = (x ^ y) + (x & y);
    return sum ^ (difference * 0x100000001b3ull) ^ (exclusive << 17) ^ (inclusive >> 11);
}

static uint64_t reference(uint64_t x) {
    const uint64_t y = ((x << 23) | (x >> 41)) ^ 0xa0761d6478bd642full;
    return (x + y) ^ ((x - y) * 0x100000001b3ull) ^ ((x ^ y) << 17) ^ ((x | y) >> 11);
}

int main() {
    const uint64_t edges[] = {0, 1, 2, 5, 10, 31, 0xffffffffull, 0x100000000ull,
                              0x8000000000000000ull, 0xffffffffffffffffull};
    for (uint64_t x : edges) {
        if (cpp_mba_identities(x) != reference(x)) {
            std::printf("MBA identity mismatch at %llu\n", static_cast<unsigned long long>(x));
            return 1;
        }
    }
    uint64_t x = 0x123456789abcdef0ull;
    for (unsigned i = 0; i < 256; ++i) {
        x = x * 6364136223846793005ull + 1442695040888963407ull;
        if (cpp_mba_identities(x) != reference(x)) {
            std::printf("MBA identity mismatch at generated input %u\n", i);
            return 1;
        }
    }
    std::printf("MBA identities: 266 reference comparisons passed\n");
    return 0;
}
