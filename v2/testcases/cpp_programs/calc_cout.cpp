/* Standalone CRT stress sample, not a pure computation smoke test.
 * Lift target: calc_cout — external call handling.
 * std::cout enters the statically linked CRT; unsupported instructions remain
 * fail-closed. Do not pin whichever CRT instruction happens to reject first. */
#include <iostream>

__declspec(noinline)
int calc_cout(int x) {
    int result = x * 3 + 7;
    std::cout << result;
    return result;
}

int main() {
    int r = calc_cout(10);
    return r;
}
