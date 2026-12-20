/* Bytecode VM dispatched through a const function-pointer table.
 * Lift target: vm_handler_bytecode_unbounded_target.
 * Two-byte instructions are [opcode, operand]. Unlike
 * vm_handler_bytecode_bounded, the loop exits only when the shifted input
 * reaches zero (0..32 rounds), so the lifter must keep a runtime loop while
 * resolving every indirect handler call from the read-only tables.
 */
#include <limits.h>

struct UnboundedState {
    unsigned value;
    unsigned acc;
    unsigned pc;
    unsigned running;
};

typedef void (*UnboundedHandler)(struct UnboundedState *, unsigned);

enum UnboundedOpcode {
    UNBOUNDED_MIX = 0,
    UNBOUNDED_SHR = 1,
    UNBOUNDED_JNZ = 2,
    UNBOUNDED_HALT = 3
};

__declspec(noinline)
static void handle_mix(struct UnboundedState *state, unsigned operand) {
    state->acc = (state->acc ^ (state->value & 0xffu)) * operand + 1u;
}

__declspec(noinline)
static void handle_shr(struct UnboundedState *state, unsigned operand) {
    state->value >>= operand;
}

__declspec(noinline)
static void handle_jnz(struct UnboundedState *state, unsigned destination) {
    if (state->value != 0u) {
        state->pc = destination;
    }
}

__declspec(noinline)
static void handle_halt(struct UnboundedState *state, unsigned operand) {
    (void)operand;
    state->running = 0u;
}

__declspec(noinline)
unsigned vm_handler_bytecode_unbounded_target(unsigned x) {
    static const unsigned char program[] = {
        UNBOUNDED_MIX, 33, UNBOUNDED_SHR, 1, UNBOUNDED_JNZ, 0, UNBOUNDED_HALT, 0
    };
    static const UnboundedHandler handlers[] = {
        handle_mix, handle_shr, handle_jnz, handle_halt
    };
    struct UnboundedState state;
    state.value = x;
    state.acc = 5381u;
    state.pc = 0u;
    state.running = 1u;

    while (state.running != 0u) {
        unsigned opcode = program[state.pc++];
        unsigned operand = program[state.pc++];
        handlers[opcode](&state, operand);
    }
    return state.acc;
}

static unsigned reference(unsigned x) {
    unsigned acc = 5381u;
    do {
        acc = (acc ^ (x & 0xffu)) * 33u + 1u;
        x >>= 1;
    } while (x != 0u);
    return acc;
}

int main(void) {
    static const unsigned inputs[] = {0u, 1u, 2u, 5u, 10u, 31u, 255u, 0x80000000u, UINT_MAX};
    unsigned i;
    for (i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {
        if (vm_handler_bytecode_unbounded_target(inputs[i]) != reference(inputs[i])) {
            return 1;
        }
    }
    return 0;
}
