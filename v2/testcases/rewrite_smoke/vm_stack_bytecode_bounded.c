/* Original array-stack bytecode VM; no host calls inside the target.
 * Lift target: vm_stack_bytecode_bounded_target.
 * Byte operands encode literals and absolute byte offsets. JNZ pops its
 * condition and branches backward to byte 1 for (x & 1) + 1 rounds (1..2).
 * The accumulator stays on the operand stack; its maximum depth is two.
 * PUSH_COUNT/JNZ balance the stack, so HALT always has exactly one value.
 * All value arithmetic is unsigned, including wraparound at UINT_MAX.
 */
#include <limits.h>

enum StackOpcode {
    STACK_INPUT = 1,
    STACK_LITERAL = 2,
    STACK_MUL = 3,
    STACK_ADD = 4,
    STACK_DEC_COUNT = 5,
    STACK_PUSH_COUNT = 6,
    STACK_JNZ = 7,
    STACK_HALT = 8
};

__declspec(noinline)
unsigned vm_stack_bytecode_bounded_target(unsigned x) {
    static const unsigned char program[] = {
        STACK_INPUT,
        STACK_LITERAL, 3, STACK_MUL,
        STACK_LITERAL, 7, STACK_ADD,
        STACK_DEC_COUNT, STACK_PUSH_COUNT, STACK_JNZ, 1,
        STACK_HALT
    };
    unsigned stack[2];
    unsigned sp = 0;
    unsigned pc = 0;
    unsigned remaining = (x & 1u) + 1u;

    for (;;) {
        unsigned opcode = program[pc++];
        if (opcode == STACK_INPUT) {
            stack[sp++] = x;
        } else if (opcode == STACK_LITERAL) {
            stack[sp++] = program[pc++];
        } else if (opcode == STACK_MUL) {
            unsigned rhs = stack[--sp];
            stack[sp - 1u] *= rhs;
        } else if (opcode == STACK_ADD) {
            unsigned rhs = stack[--sp];
            stack[sp - 1u] += rhs;
        } else if (opcode == STACK_DEC_COUNT) {
            --remaining;
        } else if (opcode == STACK_PUSH_COUNT) {
            stack[sp++] = remaining;
        } else if (opcode == STACK_JNZ) {
            unsigned destination = program[pc++];
            if (stack[--sp] != 0u) {
                pc = destination;
            }
        } else if (opcode == STACK_HALT) {
            return stack[0];
        }
    }
}

static unsigned reference(unsigned x) {
    /* Closed form for one or two applications of v -> 3*v + 7. */
    if ((x & 1u) == 0u) {
        return 3u * x + 7u;
    }
    return 9u * x + 28u;
}

int main(void) {
    static const unsigned inputs[] = {0u, 1u, 2u, 5u, 10u, 31u, 255u, UINT_MAX};
    unsigned i;
    for (i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {
        if (vm_stack_bytecode_bounded_target(inputs[i]) != reference(inputs[i])) {
            return 1;
        }
    }
    return 0;
}
