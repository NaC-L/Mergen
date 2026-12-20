/* Dense switch inside a loop: a small tokenizer-style state machine.
 * Lift target: cpp_state_machine_loop — loop-carried state selects the case.
 * Goal: the switch selector changes every iteration from computed state, so
 * each case target must be resolved per iteration, not once per call.
 */
#include <cstdio>

enum class Phase { Start, Digit, Letter, Space, Symbol, Done };

__declspec(noinline)
int cpp_state_machine_loop(int input) {
    unsigned bits = static_cast<unsigned>(input) * 0x45d9f3bu;
    Phase phase = Phase::Start;
    int score = 0;
    for (int i = 0; i < 24 && phase != Phase::Done; ++i) {
        const unsigned token = (bits >> (i % 29)) & 7u;
        switch (phase) {
        case Phase::Start:
            phase = token < 4 ? Phase::Digit : Phase::Letter;
            score += 1;
            break;
        case Phase::Digit:
            score = score * 10 + static_cast<int>(token);
            phase = token == 7 ? Phase::Done : (token & 1 ? Phase::Space : Phase::Digit);
            break;
        case Phase::Letter:
            score += static_cast<int>(token) * 3;
            phase = token > 5 ? Phase::Symbol : Phase::Letter;
            break;
        case Phase::Space:
            score -= 2;
            phase = Phase::Start;
            break;
        case Phase::Symbol:
            score ^= static_cast<int>(token << 4);
            phase = token == 0 ? Phase::Done : Phase::Digit;
            break;
        case Phase::Done:
            break;
        }
        score &= 0xfffff;
    }
    return score;
}

int main() {
    std::printf("state_machine(5)=%d state_machine(31)=%d\n",
                cpp_state_machine_loop(5), cpp_state_machine_loop(31));
    return 0;
}
