/* While loop with break and continue.
 * Lift target: cpp_early_exit_loop — data-dependent exit before the bound.
 * Goal: a loop with two exits (bound and break) and a skipped-iteration
 * path, so the trip count depends on the computed state, not only the input.
 */
#include <cstdio>

__declspec(noinline)
int cpp_early_exit_loop(int seed) {
    unsigned state = static_cast<unsigned>(seed) * 2654435761u;
    int steps = 0;
    int kept = 0;
    while (steps < 64) {
        ++steps;
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        if ((state & 3u) == 0)
            continue;
        kept += static_cast<int>(state & 0xffu);
        if (kept > 1000)
            break;
    }
    return steps * 10000 + kept;
}

int main() {
    std::printf("early_exit(1)=%d early_exit(10)=%d\n",
                cpp_early_exit_loop(1), cpp_early_exit_loop(10));
    return 0;
}
