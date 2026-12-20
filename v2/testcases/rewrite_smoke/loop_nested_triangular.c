/* Triangular nest: for over i, while over j < i, and an inner do-while.
 * Lift target: loop_nested_triangular_target.
 * Goal: the inner trip count depends on the outer induction variable, the
 * do-while always runs at least once, and a goto leaves both loops when a
 * bit of the running total is set.
 */
#include <stdio.h>

__declspec(noinline)
unsigned loop_nested_triangular_target(unsigned x) {
    const unsigned n = (x & 15u) + 1u;
    unsigned total = x;
    for (unsigned i = 0; i < n; ++i) {
        unsigned j = 0;
        while (j < i) {
            total += (i * j) ^ x;
            if (total & 0x10000u) {
                goto done;
            }
            ++j;
        }
        unsigned k = i & 3u;
        do {
            total ^= total << 1;
            total &= 0xffffu;
        } while (k-- != 0u);
    }
done:
    return total * 3u + n;
}

int main(void) {
    printf("loop_nested_triangular(31)=%u\n", loop_nested_triangular_target(31));
    return 0;
}
