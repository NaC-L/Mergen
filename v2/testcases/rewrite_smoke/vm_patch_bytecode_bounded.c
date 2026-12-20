/* Original self-modifying bytecode VM with a stack-resident program.
 * Lift target: vm_patch_bytecode_bounded_target.
 * PATCH reads its byte-offset operand and writes an input-derived immediate
 * into a later ADD instruction, before that instruction is ever fetched.
 * Each byte is assigned separately: no local aggregate copy or memcpy.
 * Plain program: PATCH byte 5; MUL 3; ADD patched; JNZ byte 2; HALT.
 * There are 1..2 unsigned arithmetic rounds and at most eight dispatches.
 * The patched immediate is 1..16; code bytes and branch targets stay fixed.
 */
#include <limits.h>

enum PatchOpcode {
    PATCH_WRITE = 1,
    PATCH_MUL = 2,
    PATCH_ADD = 3,
    PATCH_JNZ = 4,
    PATCH_HALT = 5
};

__declspec(noinline)
unsigned vm_patch_bytecode_bounded_target(unsigned x) {
    unsigned char program[9];
    unsigned value = x;
    unsigned remaining = (x & 1u) + 1u;
    unsigned pc = 0;
    program[0] = PATCH_WRITE;
    program[1] = 5;
    program[2] = PATCH_MUL;
    program[3] = 3;
    program[4] = PATCH_ADD;
    program[5] = 0;
    program[6] = PATCH_JNZ;
    program[7] = 2;
    program[8] = PATCH_HALT;

    for (;;) {
        unsigned opcode = program[pc++];
        if (opcode == PATCH_WRITE) {
            unsigned destination = program[pc++];
            program[destination] = (unsigned char)(((x >> 8) & 15u) + 1u);
        } else if (opcode == PATCH_MUL) {
            value *= program[pc++];
        } else if (opcode == PATCH_ADD) {
            value += program[pc++];
        } else if (opcode == PATCH_JNZ) {
            unsigned destination = program[pc++];
            --remaining;
            if (remaining != 0u) {
                pc = destination;
            }
        } else if (opcode == PATCH_HALT) {
            return value;
        }
    }
}

static unsigned reference(unsigned x) {
    unsigned addend = 1u + (x / 256u) % 16u;
    return (x & 1u) == 0u ? 3u * x + addend : 9u * x + 4u * addend;
}

int main(void) {
    static const unsigned inputs[] = {0u, 1u, 2u, 5u, 10u, 31u, 255u, UINT_MAX};
    unsigned i;
    for (i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {
        if (vm_patch_bytecode_bounded_target(inputs[i]) != reference(inputs[i])) {
            return 1;
        }
    }
    return 0;
}
