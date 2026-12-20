/* Real kernel32 imports inside a bounded loop.
 * Lift target: cpp_import_loop — MulDiv plus thread-local last-error state.
 * Standalone native program; not in rewrite_smoke because its native loader
 * uses DONT_RESOLVE_DLL_REFERENCES. Lifting must retain imported-call handoffs;
 * executing the lifted code requires a host that resolves the IAT/services.
 */
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <cstdio>

__declspec(noinline)
int cpp_import_loop(int n) {
    if (n < 0)
        n = 0;
    if (n > 32)
        n = 32;
    int total = 0;
    for (int i = 1; i <= n; ++i) {
        const int scaled = MulDiv(i, 17, 3);
        SetLastError(static_cast<DWORD>(scaled + i));
        total += scaled + static_cast<int>(GetLastError());
    }
    return total;
}

int main() {
    const int zero = cpp_import_loop(0);
    const int one = cpp_import_loop(1);
    const int five = cpp_import_loop(5);
    const int ten = cpp_import_loop(10);
    std::printf("imports: n=0:%d n=1:%d n=5:%d n=10:%d\n", zero, one, five, ten);
    return zero == 0 && one == 13 && five == 185 && ten == 679 ? 0 : 1;
}
