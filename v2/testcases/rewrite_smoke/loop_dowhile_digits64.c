/* Do-while decimal digit reversal over a scrambled 64-bit value.
 * Lift target: loop_dowhile_digits64_target.
 * Goal: a bottom-tested loop with 64-bit DIV by a constant at /Od; the
 * digit count (1..20) depends on the input.
 */
#include <stdint.h>
#include <stdio.h>

__declspec(noinline)
uint64_t loop_dowhile_digits64_target(uint64_t x) {
    uint64_t v = x * 0x2545f4914f6cdd1dull;
    uint64_t reversed = 0;
    uint64_t sum = 0;
    uint64_t count = 0;
    do {
        const uint64_t digit = v % 10u;
        reversed = reversed * 10u + digit;
        sum += digit;
        v /= 10u;
        ++count;
    } while (v != 0u);
    return reversed ^ (sum << 56) ^ (count << 48);
}

int main(void) {
    printf("loop_dowhile_digits64(31)=%llu\n", (unsigned long long)loop_dowhile_digits64_target(31));
    return 0;
}
