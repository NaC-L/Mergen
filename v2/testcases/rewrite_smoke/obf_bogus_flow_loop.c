/* Loop padded with bogus control flow, junk volatile stores, and a dead goto.
 * Lift target: obf_bogus_flow_loop_target.
 * Goal: q*q mod 4 is 0 or 1 for every q, even under 32-bit wraparound, so
 * the `== 2` arm never runs; (q | 0x80000000) >> 31 is always 1, so the
 * goto into the loop tail is dead.  Both dead arms touch a volatile stack
 * slot that the live result also reads, so the slot must stay coherent.
 */
#include <stdio.h>

__declspec(noinline)
int obf_bogus_flow_loop_target(int x) {
    volatile int junk = 0;
    unsigned v = (unsigned)x * 2654435761u;
    const unsigned rounds = ((unsigned)x & 15u) + 2u;
    for (unsigned i = 0; i < rounds; ++i) {
        const unsigned q = v ^ i;
        if ((q * q) % 4u == 2u) {
            junk += 7;
            v *= 31u;
            continue;
        }
        v ^= v >> 7;
        v += i * 0x45d9f3bu;
        if (((q | 0x80000000u) >> 31) == 0u) {
            junk -= 3;
            goto fake;
        }
        v = (v << 3) | (v >> 29);
        continue;
    fake:
        v -= (unsigned)junk;
    }
    return (int)(v ^ (unsigned)junk);
}

int main(void) {
    printf("obf_bogus_flow_loop(31)=%d\n", obf_bogus_flow_loop_target(31));
    return 0;
}
