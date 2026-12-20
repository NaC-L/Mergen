/* Original four-register VM with four-byte fixed-width instructions.
 * Lift target: vm_register_bytecode_bounded_target.
 * Encoding: [opcode, destination/condition, source, source/immediate].
 * ADDI uses an immediate; JNZ uses an instruction index in the last byte.
 * Registers r0..r3 hold the value, count, multiplier and changing XOR mask.
 * The backward branch to instruction 0 takes at most once: 1..2 rounds.
 * Every register is assigned separately; arithmetic wraps unsigned.
 */
#include <limits.h>

enum RegisterOpcode {
    REGISTER_MUL = 1,
    REGISTER_XOR = 2,
    REGISTER_ADDI = 3,
    REGISTER_DEC = 4,
    REGISTER_JNZ = 5,
    REGISTER_HALT = 6
};

__declspec(noinline)
unsigned vm_register_bytecode_bounded_target(unsigned x) {
    static const unsigned char program[] = {
        REGISTER_MUL, 0, 0, 2,
        REGISTER_XOR, 0, 0, 3,
        REGISTER_ADDI, 3, 3, 2,
        REGISTER_DEC, 1, 0, 0,
        REGISTER_JNZ, 1, 0, 0,
        REGISTER_HALT, 0, 0, 0
    };
    unsigned registers[4];
    unsigned pc = 0;
    registers[0] = x;
    registers[1] = (x & 1u) + 1u;
    registers[2] = 5u;
    registers[3] = 11u;

    for (;;) {
        unsigned offset = 4u * pc;
        unsigned opcode = program[offset];
        unsigned destination = program[offset + 1u];
        unsigned source = program[offset + 2u];
        unsigned operand = program[offset + 3u];
        ++pc;
        if (opcode == REGISTER_MUL) {
            registers[destination] = registers[source] * registers[operand];
        } else if (opcode == REGISTER_XOR) {
            registers[destination] = registers[source] ^ registers[operand];
        } else if (opcode == REGISTER_ADDI) {
            registers[destination] = registers[source] + operand;
        } else if (opcode == REGISTER_DEC) {
            --registers[destination];
        } else if (opcode == REGISTER_JNZ) {
            if (registers[destination] != 0u) {
                pc = operand;
            }
        } else if (opcode == REGISTER_HALT) {
            return registers[destination];
        }
    }
}

static unsigned reference(unsigned x) {
    unsigned first = (5u * x) ^ 11u;
    return (x & 1u) != 0u ? (5u * first) ^ 13u : first;
}

int main(void) {
    static const unsigned inputs[] = {0u, 1u, 2u, 5u, 10u, 31u, 255u, UINT_MAX};
    unsigned i;
    for (i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {
        if (vm_register_bytecode_bounded_target(inputs[i]) != reference(inputs[i])) {
            return 1;
        }
    }
    return 0;
}
