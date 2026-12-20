/* Nested loops with a symbolic outer bound and a dependent inner bound.
 * Lift target: cpp_nested_loops — triangle iteration, mixed arithmetic.
 * Goal: two-level loop nest where the inner trip count depends on the outer
 * induction variable; the result is not constant-foldable without the input.
 */
#include <cstdint>
#include <cstdio>

__declspec(noinline)
uint64_t cpp_nested_loops(uint64_t n) {
    if (n > 12)
        n = 12;

    uint64_t acc = 0x9e3779b97f4a7c15ull;
    for (uint64_t i = 0; i < n; ++i) {
        for (uint64_t j = 0; j <= i; ++j) {
            acc += (i * 31 + j) ^ (acc >> 7);
            acc = (acc << 3) | (acc >> 61);
        }
        acc ^= i * 0x100000001b3ull;
    }
    return acc;
}

int main() {
    std::printf("nested(5)=%llu nested(31)=%llu\n",
                static_cast<unsigned long long>(cpp_nested_loops(5)),
                static_cast<unsigned long long>(cpp_nested_loops(31)));
    return 0;
}
