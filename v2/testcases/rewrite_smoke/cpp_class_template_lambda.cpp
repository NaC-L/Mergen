/* Ordinary C++ abstractions: a class with member state, a function template,
 * and a capturing lambda, all as real out-of-line calls at /Od.
 * Lift target: cpp_class_template_lambda — this-pointer calls, stack objects.
 * Goal: member functions receive `this` in RCX and mutate a stack object;
 * the lambda's captures are read through its closure object.
 */
#include <cstdint>
#include <cstdio>

class Accumulator {
public:
    explicit Accumulator(uint64_t seed) : total_(seed), count_(0) {}

    void add(uint64_t value) {
        total_ = total_ * 33 + value;
        ++count_;
    }

    uint64_t mix() const { return total_ ^ (static_cast<uint64_t>(count_) << 48); }

private:
    uint64_t total_;
    unsigned count_;
};

template <typename T>
T rotate_left(T value, unsigned amount) {
    constexpr unsigned bits = sizeof(T) * 8;
    amount %= bits;
    return amount == 0 ? value : static_cast<T>((value << amount) | (value >> (bits - amount)));
}

__declspec(noinline)
uint64_t cpp_class_template_lambda(uint64_t x) {
    Accumulator acc(x);
    const uint64_t bias = x * 3 + 1;
    auto step = [&acc, bias](uint64_t i) {
        acc.add(rotate_left<uint64_t>(i + bias, static_cast<unsigned>(i)));
    };
    for (uint64_t i = 0; i < (x & 7) + 3; ++i)
        step(i);
    const uint32_t narrow = rotate_left<uint32_t>(static_cast<uint32_t>(x), 13);
    return acc.mix() + narrow;
}

int main() {
    std::printf("ctl(5)=%llu\n", static_cast<unsigned long long>(cpp_class_template_lambda(5)));
    return 0;
}
