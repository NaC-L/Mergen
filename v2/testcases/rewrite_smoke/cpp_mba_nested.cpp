/* Nested MBA with multiplication and an invertible affine encoding.
 * Lift target: cpp_mba_nested — composed identities, nonlinear arithmetic.
 * 0xcccccccccccccccd is the multiplicative inverse of 5 modulo 2^64.
 * The plain reference uses a*a - b*b instead of the encoded product.
 */
#include <cstdint>
#include <cstdio>

__declspec(noinline)
uint64_t cpp_mba_nested(uint64_t x) {
    const uint64_t a = x ^ 0x9e3779b97f4a7c15ull;
    const uint64_t b = ((x << 9) | (x >> 55)) + 0xd1b54a32d192ed03ull;
    const uint64_t sum = (a | b) + (a & b);
    const uint64_t difference = (a ^ ~b) + ((a & ~b) << 1) + 1ull;
    const uint64_t product = sum * difference;
    const uint64_t exclusive = (a | b) - (a & b);
    const uint64_t combined = (product ^ exclusive) + ((product & exclusive) << 1);
    const uint64_t encoded = combined * 5ull + 0x3141592653589793ull;
    const uint64_t decoded = (encoded + ~0x3141592653589793ull + 1ull) * 0xcccccccccccccccdull;
    const uint64_t mask = 0xfedcba9876543210ull;
    return (decoded | mask) - (decoded & mask);
}

static uint64_t reference(uint64_t x) {
    const uint64_t a = x ^ 0x9e3779b97f4a7c15ull;
    const uint64_t b = ((x << 9) | (x >> 55)) + 0xd1b54a32d192ed03ull;
    return (a * a - b * b + (a ^ b)) ^ 0xfedcba9876543210ull;
}

int main() {
    const uint64_t edges[] = {0, 1, 2, 5, 10, 31, 0xffffffffull, 0x100000000ull,
                              0x8000000000000000ull, 0xffffffffffffffffull};
    for (uint64_t x : edges) {
        if (cpp_mba_nested(x) != reference(x)) {
            std::printf("Nested MBA mismatch at %llu\n", static_cast<unsigned long long>(x));
            return 1;
        }
    }
    uint64_t x = 0xfedcba9876543210ull;
    for (unsigned i = 0; i < 256; ++i) {
        x = x * 6364136223846793005ull + 1442695040888963407ull;
        if (cpp_mba_nested(x) != reference(x)) {
            std::printf("Nested MBA mismatch at generated input %u\n", i);
            return 1;
        }
    }
    std::printf("Nested MBA: 266 reference comparisons passed\n");
    return 0;
}
