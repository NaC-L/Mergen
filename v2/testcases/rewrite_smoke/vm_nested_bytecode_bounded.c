/* Original nested interpreters, each reading its own immutable bytecode.
 * Lift target: vm_nested_bytecode_bounded_target.
 * Outer CALL_MICRO executes a real noinline inner interpreter, not a
 * duplicated arithmetic handler. Both JNZ operands are absolute byte offsets.
 * Outer loop: (x & 1) + 1 rounds (1..2). Inner loop: exactly two rounds
 * of MUL 3; ADD 1 per call. Total inner arithmetic rounds never exceed four.
 * Both VM frames are scalar locals and all arithmetic is unsigned.
 */
#include <limits.h>

enum MicroOpcode {
    MICRO_MUL = 1,
    MICRO_ADD = 2,
    MICRO_JNZ = 3,
    MICRO_HALT = 4
};

enum OuterOpcode {
    OUTER_CALL_MICRO = 0x11,
    OUTER_JNZ = 0x22,
    OUTER_HALT = 0x33
};

__declspec(noinline)
static unsigned run_micro(unsigned value) {
    static const unsigned char program[] = {
        MICRO_MUL, 3, MICRO_ADD, 1, MICRO_JNZ, 0, MICRO_HALT
    };
    unsigned pc = 0;
    unsigned remaining = 2u;

    for (;;) {
        unsigned opcode = program[pc++];
        if (opcode == MICRO_MUL) {
            value *= program[pc++];
        } else if (opcode == MICRO_ADD) {
            value += program[pc++];
        } else if (opcode == MICRO_JNZ) {
            unsigned destination = program[pc++];
            --remaining;
            if (remaining != 0u) {
                pc = destination;
            }
        } else if (opcode == MICRO_HALT) {
            return value;
        }
    }
}

__declspec(noinline)
unsigned vm_nested_bytecode_bounded_target(unsigned x) {
    static const unsigned char program[] = {
        OUTER_CALL_MICRO, OUTER_JNZ, 0, OUTER_HALT
    };
    unsigned value = x;
    unsigned remaining = (x & 1u) + 1u;
    unsigned pc = 0;

    for (;;) {
        unsigned opcode = program[pc++];
        if (opcode == OUTER_CALL_MICRO) {
            value = run_micro(value);
        } else if (opcode == OUTER_JNZ) {
            unsigned destination = program[pc++];
            --remaining;
            if (remaining != 0u) {
                pc = destination;
            }
        } else if (opcode == OUTER_HALT) {
            return value;
        }
    }
}

static unsigned reference(unsigned x) {
    /* Collapse the inner two-round recurrence, then the outer recurrence. */
    return (x & 1u) == 0u ? 9u * x + 4u : 81u * x + 40u;
}

int main(void) {
    static const unsigned inputs[] = {0u, 1u, 2u, 5u, 10u, 31u, 255u, UINT_MAX};
    unsigned i;
    for (i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {
        if (vm_nested_bytecode_bounded_target(inputs[i]) != reference(inputs[i])) {
            return 1;
        }
    }
    return 0;
}
