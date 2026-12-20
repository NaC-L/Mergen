/* While loop with an MBA-encoded condition, MBA updates, and opaque predicates.
 * Lift target: obf_opaque_mba_while_target.
 * Goal: `i < n` is written as the sign of (i ^ n) - 2*(~i & n), which equals
 * i - n; n <= 34, so the signed view is exact.  The increment is
 * (i | 1) + (i & 1), which equals i + 1.  y*(y+1) is always even (true
 * predicate) and (y | 1) always has bit 0 set (false predicate), including
 * under wraparound; both dead arms have defined semantics.
 */
#include <stdio.h>

__declspec(noinline)
unsigned obf_opaque_mba_while_target(unsigned x) {
    const unsigned n = (x & 31u) + 3u;
    unsigned i = 0;
    unsigned acc = 0x1234u;
    while ((int)((i ^ n) - ((~i & n) << 1)) < 0) {
        const unsigned y = i * 0x01000193u + x;
        if (((y * (y + 1u)) & 1u) == 0u) {
            acc = (acc ^ i) + 2u * (acc & i);
            acc = acc * 0x9e37u + ((x | i) - (x & i));
        } else {
            acc = ~acc;
        }
        if (((y | 1u) & 1u) == 0u) {
            acc = 0;
            break;
        }
        i = (i | 1u) + (i & 1u);
    }
    return acc;
}

int main(void) {
    const unsigned inputs[] = {0u, 1u, 2u, 5u, 10u, 31u, 255u, ~0u};
    for (unsigned j = 0; j < sizeof(inputs) / sizeof(inputs[0]); ++j) {
        const unsigned x = inputs[j];
        unsigned expected = 0x1234u;
        for (unsigned i = 0; i < (x & 31u) + 3u; ++i) {
            expected = (expected + i) * 0x9e37u + (x ^ i);
        }
        if (obf_opaque_mba_while_target(x) != expected) {
            printf("Opaque MBA while mismatch at %u\n", x);
            return 1;
        }
    }
    printf("Opaque MBA while: 8 reference comparisons passed\n");
    return 0;
}
