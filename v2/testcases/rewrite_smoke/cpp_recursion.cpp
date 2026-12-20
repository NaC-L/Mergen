/* Direct and mutual recursion with input-dependent depth.
 * Lift target: cpp_recursion — real CALL/RET frames, not inlined.
 * Goal: nested stack frames whose depth depends on the argument; every
 * RET must return to its own caller's continuation.
 */
#include <cstdio>

__declspec(noinline)
static int popcount_rec(unsigned x) {
    if (x == 0)
        return 0;
    return static_cast<int>(x & 1u) + popcount_rec(x >> 1);
}

static bool is_odd(unsigned n);

__declspec(noinline)
static bool is_even(unsigned n) {
    return n == 0 ? true : is_odd(n - 1);
}

__declspec(noinline)
static bool is_odd(unsigned n) {
    return n == 0 ? false : is_even(n - 1);
}

__declspec(noinline)
int cpp_recursion(int n) {
    const unsigned u = static_cast<unsigned>(n) & 31u;
    return popcount_rec(u * 0x01010101u) * 100 + (is_even(u) ? 7 : 3);
}

int main() {
    std::printf("recursion(5)=%d recursion(10)=%d\n", cpp_recursion(5), cpp_recursion(10));
    return 0;
}
