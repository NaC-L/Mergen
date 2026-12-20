/* Ordinary counted loop with unsigned wraparound and a bounded trip count.
 * Lift target: cpp_counted_loop — zero trips, runtime count, integer recurrence.
 */
#include <cstdint>
#include <cstdio>

__declspec(noinline)
uint64_t cpp_counted_loop(uint64_t n) {
    if (n > 64)
        n = 64;
    uint64_t value = 0xcbf29ce484222325ull;
    for (uint64_t i = 0; i < n; ++i)
        value = (value ^ (i + 1)) * 0x100000001b3ull;
    return value;
}

int main() {
    const uint64_t zero = cpp_counted_loop(0);
    const uint64_t one = cpp_counted_loop(1);
    std::printf("counted(0)=%llu counted(1)=%llu counted(31)=%llu\n",
                static_cast<unsigned long long>(zero), static_cast<unsigned long long>(one),
                static_cast<unsigned long long>(cpp_counted_loop(31)));
    return zero == 0xcbf29ce484222325ull &&
           one == ((zero ^ 1ull) * 0x100000001b3ull) ? 0 : 1;
}
