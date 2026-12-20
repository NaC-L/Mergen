/* MBA-encoded loop updates guarded by an always-true opaque predicate.
 * Lift target: cpp_mba_opaque_loop — unsigned parity and a zero MBA identity.
 * x*(x+1) is even modulo 2^64, including wraparound at UINT64_MAX.
 * The other predicate term is (x|k)+(x&k)-(x+k), identically zero.
 * The unreachable branch has defined semantics; correctness does not rely
 * on undefined behavior or compiler assumptions about signed overflow.
 */
#include <cstdint>
#include <cstdio>

__declspec(noinline)
uint64_t cpp_mba_opaque_loop(uint64_t x) {
    uint64_t state = x ^ 0x243f6a8885a308d3ull;
    const uint64_t rounds = (x & 7ull) + 1ull;
    for (uint64_t i = 0; i < rounds; ++i) {
        const uint64_t key = (i + 1ull) * 0x9e3779b97f4a7c15ull;
        const uint64_t zero = (state | key) + (state & key) - (state + key);
        if (((state * (state + 1ull)) & 1ull) == zero) {
            state = (state ^ key) + ((state & key) << 1);
            state = (state << 7) | (state >> 57);
            state = (state | i) - (state & i);
        } else {
            state = state * 17ull + key;
        }
    }
    return state;
}

static uint64_t reference(uint64_t x) {
    uint64_t state = x ^ 0x243f6a8885a308d3ull;
    for (uint64_t i = 0; i < (x & 7ull) + 1ull; ++i) {
        state += (i + 1ull) * 0x9e3779b97f4a7c15ull;
        state = (state << 7) | (state >> 57);
        state ^= i;
    }
    return state;
}

int main() {
    const uint64_t edges[] = {0, 1, 2, 5, 10, 31, 0xffffffffull, 0x100000000ull,
                              0x8000000000000000ull, 0xffffffffffffffffull};
    for (uint64_t x : edges) {
        if (cpp_mba_opaque_loop(x) != reference(x)) {
            std::printf("Opaque-loop mismatch at %llu\n", static_cast<unsigned long long>(x));
            return 1;
        }
    }
    uint64_t x = 0x0123456789abcdefull;
    for (unsigned i = 0; i < 256; ++i) {
        x = x * 6364136223846793005ull + 1442695040888963407ull;
        if (cpp_mba_opaque_loop(x) != reference(x)) {
            std::printf("Opaque-loop mismatch at generated input %u\n", i);
            return 1;
        }
    }
    std::printf("Opaque MBA loop: 266 reference comparisons passed\n");
    return 0;
}
