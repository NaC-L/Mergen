/* Original position-key encoded bytecode with sparse, shuffled opcodes.
 * Lift target: vm_encoded_bytecode_bounded_target.
 * Every byte, including immediates/branch offsets, is XOR-encoded with
 * key(position) = (0x5A + 13*position) & 255. No decoded copy is made.
 * Plain program: ADD 9; XOR 0xA7; DEC; JNZ byte 0; HALT.
 * The backward branch executes (x & 1) + 1 rounds (1..2); unsigned only.
 */
#include <limits.h>

enum EncodedOpcode {
    ENCODED_ADD = 0x27,
    ENCODED_XOR = 0xD1,
    ENCODED_DEC = 0x64,
    ENCODED_JNZ = 0x95,
    ENCODED_HALT = 0x0E
};

__declspec(noinline)
unsigned vm_encoded_bytecode_bounded_target(unsigned x) {
    static const unsigned char program[] = {
        ENCODED_ADD ^ 0x5A, 9 ^ 0x67,
        ENCODED_XOR ^ 0x74, 0xA7 ^ 0x81,
        ENCODED_DEC ^ 0x8E,
        ENCODED_JNZ ^ 0x9B, 0 ^ 0xA8,
        ENCODED_HALT ^ 0xB5
    };
    unsigned value = x;
    unsigned remaining = (x & 1u) + 1u;
    unsigned pc = 0;

    for (;;) {
        unsigned position = pc++;
        unsigned opcode = program[position] ^ ((0x5Au + 13u * position) & 255u);
        if (opcode == ENCODED_ADD || opcode == ENCODED_XOR) {
            unsigned operand;
            position = pc++;
            operand = program[position] ^ ((0x5Au + 13u * position) & 255u);
            if (opcode == ENCODED_ADD) {
                value += operand;
            } else {
                value ^= operand;
            }
        } else if (opcode == ENCODED_DEC) {
            --remaining;
        } else if (opcode == ENCODED_JNZ) {
            unsigned destination;
            position = pc++;
            destination = program[position] ^ ((0x5Au + 13u * position) & 255u);
            if (remaining != 0u) {
                pc = destination;
            }
        } else if (opcode == ENCODED_HALT) {
            return value;
        }
    }
}

static unsigned reference(unsigned x) {
    unsigned first = (x + 9u) ^ 0xA7u;
    return (x & 1u) == 0u ? first : (first + 9u) ^ 0xA7u;
}

int main(void) {
    static const unsigned inputs[] = {0u, 1u, 2u, 5u, 10u, 31u, 255u, UINT_MAX};
    unsigned i;
    for (i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {
        if (vm_encoded_bytecode_bounded_target(inputs[i]) != reference(inputs[i])) {
            return 1;
        }
    }
    return 0;
}
