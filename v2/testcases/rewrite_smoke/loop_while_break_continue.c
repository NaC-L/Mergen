/* While loop with a data-dependent continue and a data-dependent break.
 * Lift target: loop_while_break_continue_target.
 * Goal: two loop exits (the 200-iteration bound and the accumulator
 * threshold) plus a continue edge that skips the body; which edge fires on
 * each iteration depends on the input.
 */
#include <stdio.h>

__declspec(noinline)
int loop_while_break_continue_target(int x) {
    const unsigned n = (unsigned)x;
    unsigned i = 0;
    unsigned acc = 0;
    unsigned skipped = 0;
    while (i < 200u) {
        ++i;
        if ((i * 7u + n) % 5u == 0u) {
            ++skipped;
            continue;
        }
        acc += i ^ n;
        if (acc > 400u + n * 3u) {
            break;
        }
    }
    return (int)(acc * 1000u + i * 10u + skipped);
}

int main(void) {
    printf("loop_while_break_continue(10)=%d\n", loop_while_break_continue_target(10));
    return 0;
}
