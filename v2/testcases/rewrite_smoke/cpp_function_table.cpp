/* Calls through a constant table of function pointers.
 * Lift target: cpp_function_table — indirect CALL via an image-resident table.
 * Goal: the table index is computed from loop-carried state, so each call
 * target is one of a bounded set read from .rdata.
 */
#include <cstdint>
#include <cstdio>

using Op = uint64_t (*)(uint64_t, uint64_t);

static uint64_t op_add(uint64_t a, uint64_t b) { return a + b; }
static uint64_t op_xor(uint64_t a, uint64_t b) { return a ^ (b << 9); }
static uint64_t op_mul(uint64_t a, uint64_t b) { return a * (b | 1); }
static uint64_t op_rot(uint64_t a, uint64_t b) { return (a >> (b & 63)) | (a << ((64 - (b & 63)) & 63)); }

static const Op kOps[4] = {op_add, op_xor, op_mul, op_rot};

__declspec(noinline)
uint64_t cpp_function_table(uint64_t x) {
    uint64_t value = x + 0x1234;
    for (uint64_t i = 0; i < 10; ++i)
        value = kOps[(value ^ i) & 3](value, x + i);
    return value;
}

int main() {
    std::printf("table(5)=%llu\n", static_cast<unsigned long long>(cpp_function_table(5)));
    return 0;
}
