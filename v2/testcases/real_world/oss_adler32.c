/* Altered standalone version of zlib 1.3.1's scalar adler32_z.
 * Copyright (C) 1995-2011, 2016 Mark Adler
 * Upstream source (pinned):
 * https://github.com/madler/zlib/blob/51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf/adler32.c
 * Adaptations: use fixed-width types and ordinary modulo; omit zlib ABI,
 * NO_DIVIDE alternatives, and combine APIs. Keep short-input paths, DO16,
 * and NMAX block reduction. Add an input-derived message and known vectors.
 * Lift target: oss_adler32_target.
 *
 * Copyright notice:
 *
 *  (C) 1995-2022 Jean-loup Gailly and Mark Adler
 *
 *   This software is provided 'as-is', without any express or implied
 *   warranty.  In no event will the authors be held liable for any damages
 *   arising from the use of this software.
 *
 *   Permission is granted to anyone to use this software for any purpose,
 *   including commercial applications, and to alter it and redistribute it
 *   freely, subject to the following restrictions:
 *
 *   1. The origin of this software must not be misrepresented; you must not
 *      claim that you wrote the original software. If you use this software
 *      in a product, an acknowledgment in the product documentation would be
 *      appreciated but is not required.
 *   2. Altered source versions must be plainly marked as such, and must not be
 *      misrepresented as being the original software.
 *   3. This notice may not be removed or altered from any source distribution.
 *
 *   Jean-loup Gailly        Mark Adler
 *   jloup@gzip.org          madler@alumni.caltech.edu
 */
#include <stdint.h>
#include <stdio.h>

#define BASE 65521U
#define NMAX 5552U
#define DO1(buf,i) {adler += (buf)[i]; sum2 += adler;}
#define DO2(buf,i) DO1(buf,i); DO1(buf,i+1);
#define DO4(buf,i) DO2(buf,i); DO2(buf,i+2);
#define DO8(buf,i) DO4(buf,i); DO4(buf,i+4);
#define DO16(buf) DO8(buf,0); DO8(buf,8);

static uint32_t adler32_bytes(uint32_t adler, const uint8_t *buf, uint32_t len) {
    uint32_t sum2;
    uint32_t n;

    sum2 = (adler >> 16) & 0xffff;
    adler &= 0xffff;

    if (len == 1) {
        adler += buf[0];
        if (adler >= BASE)
            adler -= BASE;
        sum2 += adler;
        if (sum2 >= BASE)
            sum2 -= BASE;
        return adler | (sum2 << 16);
    }

    if (buf == NULL)
        return 1;

    if (len < 16) {
        while (len--) {
            adler += *buf++;
            sum2 += adler;
        }
        if (adler >= BASE)
            adler -= BASE;
        sum2 %= BASE;
        return adler | (sum2 << 16);
    }

    while (len >= NMAX) {
        len -= NMAX;
        n = NMAX / 16;
        do {
            DO16(buf);
            buf += 16;
        } while (--n);
        adler %= BASE;
        sum2 %= BASE;
    }

    if (len) {
        while (len >= 16) {
            len -= 16;
            DO16(buf);
            buf += 16;
        }
        while (len--) {
            adler += *buf++;
            sum2 += adler;
        }
        adler %= BASE;
        sum2 %= BASE;
    }
    return adler | (sum2 << 16);
}

__declspec(noinline)
uint64_t oss_adler32_target(uint64_t x) {
    uint8_t message[64];
    for (uint32_t i = 0; i < 64; ++i) {
        message[i] = (uint8_t)((x >> ((i & 7) * 8)) + i * 17);
    }
    return adler32_bytes(1, message, (uint32_t)((x * 7) & 63));
}

int main(void) {
    const uint8_t vector[] = "Wikipedia";
    if (adler32_bytes(1, vector, 9) != UINT32_C(0x11e60398) ||
        adler32_bytes(1, vector, 0) != 1 ||
        adler32_bytes(0, NULL, 0) != 1) {
        puts("adler32: reference vector mismatch");
        return 1;
    }
    printf("oss_adler32(5)=%08llx\n", (unsigned long long)oss_adler32_target(5));
    return 0;
}
