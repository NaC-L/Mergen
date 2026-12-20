/* Pointer-taking kernel32 imports with image-resident strings.
 * Lift target: cpp_import_strings — lstrlenA and lstrcmpA through the IAT.
 * Standalone native program, not a rewrite_smoke native-equivalence case.
 * A lifted-code host must translate guest pointers before invoking these APIs;
 * handing raw guest VAs to host functions is not safe in callback memory mode.
 */
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <cstdio>

static const char* const kWords[] = {"", "alpha", "beta", "gamma", "delta"};

__declspec(noinline)
int cpp_import_strings(unsigned index) {
    const char* word = kWords[index % 5];
    const int length = lstrlenA(word);
    const int comparison = lstrcmpA(word, "beta");
    return length * 10 + (comparison < 0 ? 1 : comparison > 0 ? 2 : 0);
}

int main() {
    const int empty = cpp_import_strings(0);
    const int alpha = cpp_import_strings(1);
    const int beta = cpp_import_strings(2);
    const int gamma = cpp_import_strings(3);
    const int wrapped = cpp_import_strings(7);
    std::printf("string imports: empty=%d alpha=%d beta=%d gamma=%d wrapped=%d\n",
                empty, alpha, beta, gamma, wrapped);
    return empty == 1 && alpha == 51 && beta == 40 && gamma == 52 && wrapped == 40 ? 0 : 1;
}
