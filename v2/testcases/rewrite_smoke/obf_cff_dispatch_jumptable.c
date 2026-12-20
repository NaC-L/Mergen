/* Flattened set-bit loop whose dispatcher is a dense switch.
 * Lift target: obf_cff_dispatch_jumptable_target.
 * Built at /O2 (the name contains _jumptable), so the dispatcher becomes an
 * indirect JMP through a .rdata table. The XOR-encoded state lives in a
 * volatile stack slot, as in OLLVM-style flattening, so the compiler cannot
 * thread it away. The loop runs once per set bit of x: its trip count is
 * input dependent (0..32), so a correct lift keeps a runtime loop.
 */
#include <limits.h>

#define STATE_KEY 0x6d2bu

__declspec(noinline)
unsigned obf_cff_dispatch_jumptable_target(unsigned x) {
    volatile unsigned state = 0u ^ STATE_KEY;
    unsigned bits = x;
    unsigned acc = 0x9e37u;
    unsigned count = 0u;
    unsigned low = 0u;
    for (;;) {
        switch (state ^ STATE_KEY) {
        case 0u: /* loop head */
            state = (bits != 0u ? 1u : 7u) ^ STATE_KEY;
            break;
        case 1u:
            low = bits & (0u - bits);
            state = 2u ^ STATE_KEY;
            break;
        case 2u:
            acc = (acc ^ low) * 0x01000193u;
            state = 3u ^ STATE_KEY;
            break;
        case 3u:
            bits &= bits - 1u;
            state = 4u ^ STATE_KEY;
            break;
        case 4u:
            ++count;
            state = 5u ^ STATE_KEY;
            break;
        case 5u:
            acc += count;
            state = 6u ^ STATE_KEY;
            break;
        case 6u:
            acc = (acc << 5) | (acc >> 27);
            state = 0u ^ STATE_KEY;
            break;
        case 7u: /* exit */
            return acc ^ (count << 24);
        default:
            return 0xdeadu;
        }
    }
}

static unsigned reference(unsigned x) {
    unsigned acc = 0x9e37u;
    unsigned count = 0u;
    while (x != 0u) {
        acc = (acc ^ (x & (0u - x))) * 0x01000193u;
        x &= x - 1u;
        ++count;
        acc += count;
        acc = (acc << 5) | (acc >> 27);
    }
    return acc ^ (count << 24);
}

int main(void) {
    static const unsigned inputs[] = {0u, 1u, 2u, 5u, 10u, 31u, 255u, 0x80000000u, UINT_MAX};
    unsigned i;
    for (i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {
        if (obf_cff_dispatch_jumptable_target(inputs[i]) != reference(inputs[i])) {
            return 1;
        }
    }
    return 0;
}
