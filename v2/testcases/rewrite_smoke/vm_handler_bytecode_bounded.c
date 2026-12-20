/* Original bytecode VM dispatched through a const function-pointer table.
 * Lift target: vm_handler_bytecode_bounded_target.
 * Two-byte instructions are [opcode, immediate/absolute byte offset].
 * Real noinline handlers mutate a shared, individually initialized frame.
 * The branch handler decrements the count and returns to byte 0 for 1..2
 * rounds; the dispatcher performs at most seven indirect handler calls.
 * The target and handlers use no CRT and only unsigned value arithmetic.
 */
#include <limits.h>

struct HandlerState {
    unsigned value;
    unsigned remaining;
    unsigned pc;
    unsigned running;
};

typedef void (*OpcodeHandler)(struct HandlerState *, unsigned);

enum HandlerOpcode {
    HANDLER_MUL = 0,
    HANDLER_ADD = 1,
    HANDLER_JNZ = 2,
    HANDLER_HALT = 3
};

__declspec(noinline)
static void handle_mul(struct HandlerState *state, unsigned operand) {
    state->value *= operand;
}

__declspec(noinline)
static void handle_add(struct HandlerState *state, unsigned operand) {
    state->value += operand;
}

__declspec(noinline)
static void handle_jnz(struct HandlerState *state, unsigned destination) {
    --state->remaining;
    if (state->remaining != 0u) {
        state->pc = destination;
    }
}

__declspec(noinline)
static void handle_halt(struct HandlerState *state, unsigned operand) {
    (void)operand;
    state->running = 0u;
}

__declspec(noinline)
unsigned vm_handler_bytecode_bounded_target(unsigned x) {
    static const unsigned char program[] = {
        HANDLER_MUL, 3, HANDLER_ADD, 5, HANDLER_JNZ, 0, HANDLER_HALT, 0
    };
    static const OpcodeHandler handlers[] = {
        handle_mul, handle_add, handle_jnz, handle_halt
    };
    struct HandlerState state;
    state.value = x;
    state.remaining = (x & 1u) + 1u;
    state.pc = 0u;
    state.running = 1u;

    while (state.running != 0u) {
        unsigned opcode = program[state.pc++];
        unsigned operand = program[state.pc++];
        handlers[opcode](&state, operand);
    }
    return state.value;
}

static unsigned reference(unsigned x) {
    /* One or two rounds of multiplication by three then addition of five. */
    return (x & 1u) != 0u ? 9u * x + 20u : 3u * x + 5u;
}

int main(void) {
    static const unsigned inputs[] = {0u, 1u, 2u, 5u, 10u, 31u, 255u, UINT_MAX};
    unsigned i;
    for (i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {
        if (vm_handler_bytecode_bounded_target(inputs[i]) != reference(inputs[i])) {
            return 1;
        }
    }
    return 0;
}
