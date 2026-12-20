/* Hash loop whose round constants are decrypted from .rdata with a rolling key.
 * Lift target: obf_encrypted_consts64_target.
 * Goal: no round constant appears in code; each is an image-resident value
 * XORed with a key that evolves from the previously decrypted constant.
 * The round count, (x & 7) + 4, is input dependent.
 */
#include <stdint.h>
#include <stdio.h>

static const uint64_t kEncrypted[8] = {
    0x3c6ef372fe94f82bull, 0xa54ff53a5f1d36f1ull, 0x510e527fade682d1ull, 0x9b05688c2b3e6c1full,
    0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull, 0xcbbb9d5dc1059ed8ull, 0x629a292a367cd507ull,
};

__declspec(noinline)
uint64_t obf_encrypted_consts64_target(uint64_t x) {
    uint64_t key = 0x6a09e667f3bcc908ull;
    uint64_t h = x ^ 0xcbf29ce484222325ull;
    const unsigned rounds = (unsigned)(x & 7u) + 4u;
    for (unsigned r = 0; r < rounds; ++r) {
        const uint64_t c = kEncrypted[r & 7u] ^ key;
        key = ((key << 13) | (key >> 51)) + c;
        h ^= c;
        h *= 0x100000001b3ull;
        h = (h >> 29) | (h << 35);
    }
    return h;
}

int main(void) {
    printf("obf_encrypted_consts64(5)=%llu\n", (unsigned long long)obf_encrypted_consts64_target(5));
    return 0;
}
