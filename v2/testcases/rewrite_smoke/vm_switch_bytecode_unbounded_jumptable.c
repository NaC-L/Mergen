/* Bytecode interpreter with a dense opcode switch over read-only bytecode.
 * Lift target: vm_switch_bytecode_unbounded_jumptable_target.
 * Built at /O2 (the name contains _jumptable), so opcode dispatch is an
 * indirect JMP through a .rdata table. The program's loop count comes from
 * the input (1..32 rounds), so the interpreter cannot be fully unrolled; a
 * correct lift keeps one runtime loop with every handler reached directly.
 * Instructions are [opcode, operand]; jumps use absolute byte offsets.
 */
#include <limits.h>

enum SwitchOpcode {
    OP_LOADX = 0,
    OP_SETCOUNT = 1,
    OP_MULI = 2,
    OP_ADDI = 3,
    OP_XORX = 4,
    OP_ROTL = 5,
    OP_DECJNZ = 6,
    OP_HALT = 7
};

__declspec(noinline)
unsigned vm_switch_bytecode_unbounded_jumptable_target(unsigned x) {
    static const unsigned char program[] = {
        OP_LOADX, 0,
        OP_SETCOUNT, 31,
        OP_MULI, 5,
        OP_ADDI, 7,
        OP_XORX, 0,
        OP_ROTL, 3,
        OP_DECJNZ, 4,
        OP_HALT, 0
    };
    unsigned acc = 0u;
    unsigned count = 0u;
    unsigned pc = 0u;
    for (;;) {
        const unsigned opcode = program[pc];
        const unsigned operand = program[pc + 1u];
        pc += 2u;
        switch (opcode) {
        case OP_LOADX:
            acc = x;
            break;
        case OP_SETCOUNT:
            count = ((x >> 3) & operand) + 1u;
            break;
        case OP_MULI:
            acc *= operand;
            break;
        case OP_ADDI:
            acc += operand;
            break;
        case OP_XORX:
            acc ^= x;
            break;
        case OP_ROTL:
            acc = (acc << operand) | (acc >> (32u - operand));
            break;
        case OP_DECJNZ:
            if (--count != 0u) {
                pc = operand;
            }
            break;
        case OP_HALT:
            return acc;
        default:
            return 0xdeadu;
        }
    }
}

static unsigned reference(unsigned x) {
    unsigned acc = x;
    unsigned count = ((x >> 3) & 31u) + 1u;
    do {
        acc = acc * 5u + 7u;
        acc ^= x;
        acc = (acc << 3) | (acc >> 29);
    } while (--count != 0u);
    return acc;
}

int main(void) {
    static const unsigned inputs[] = {0u, 1u, 8u, 0x78u, 0xf8u, 31u, 255u, 0x80000000u, UINT_MAX};
    unsigned i;
    for (i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {
        if (vm_switch_bytecode_unbounded_jumptable_target(inputs[i]) != reference(inputs[i])) {
            return 1;
        }
    }
    return 0;
}
