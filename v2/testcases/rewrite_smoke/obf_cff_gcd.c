/* Control-flow-flattened Euclid GCD with XOR-encoded dispatcher states.
 * Lift target: obf_cff_gcd_target.
 * Goal: the loop head, body, and exit exist only as cases of one switch
 * dispatcher; the next state is stored XOR-encoded, so recovering the
 * original loop requires data flow through the state variable.  The
 * Euclid trip count depends on the input.
 */
#include <stdio.h>

#define STATE_KEY 0x5a3cu

__declspec(noinline)
unsigned obf_cff_gcd_target(unsigned x) {
    unsigned a = x * 12u + 18u;
    unsigned b = x * 8u + 30u;
    unsigned t = 0;
    unsigned steps = 0;
    unsigned state = 0x11u ^ STATE_KEY;
    for (;;) {
        switch (state ^ STATE_KEY) {
        case 0x11u: /* loop head */
            state = (b != 0u ? 0x27u : 0x3bu) ^ STATE_KEY;
            break;
        case 0x27u: /* loop body */
            t = a % b;
            a = b;
            b = t;
            ++steps;
            state = 0x11u ^ STATE_KEY;
            break;
        case 0x3bu: /* exit */
            return a * 64u + steps;
        default:
            return 0xdeadu;
        }
    }
}

int main(void) {
    const unsigned inputs[] = {0u, 1u, 2u, 5u, 10u, 31u, 255u, ~0u};
    for (unsigned i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {
        unsigned a = inputs[i] * 12u + 18u;
        unsigned b = inputs[i] * 8u + 30u;
        unsigned steps = 0;
        while (b != 0u) {
            const unsigned remainder = a % b;
            a = b;
            b = remainder;
            ++steps;
        }
        if (obf_cff_gcd_target(inputs[i]) != a * 64u + steps) {
            printf("Flattened GCD mismatch at %u\n", inputs[i]);
            return 1;
        }
    }
    printf("Flattened GCD: 8 reference comparisons passed\n");
    return 0;
}
