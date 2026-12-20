/* Irreducible loop: the cycle {first, second} has two entry points.
 * Lift target: loop_irreducible_goto_target.
 * Goal: odd inputs enter at `second`, even inputs at `first`, so neither
 * block dominates the cycle.  Each pass through `first` increments n and the
 * backedge requires n < 12, bounding the loop.
 */
#include <stdio.h>

__declspec(noinline)
int loop_irreducible_goto_target(int x) {
    unsigned a = (unsigned)x;
    unsigned b = 3u;
    unsigned n = 0;
    if (a & 1u) {
        goto second;
    }
first:
    a = a * 5u + b;
    ++n;
second:
    b += a >> 3;
    if (n < 12u && ((a ^ b) & 3u) != 0u) {
        goto first;
    }
    return (int)(a ^ (b << 4) ^ (n << 24));
}

int main(void) {
    printf("loop_irreducible_goto(5)=%d loop_irreducible_goto(10)=%d\n",
           loop_irreducible_goto_target(5), loop_irreducible_goto_target(10));
    return 0;
}
