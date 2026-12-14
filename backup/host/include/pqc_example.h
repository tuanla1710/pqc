#ifndef PQC_EXAMPLE_H
#define PQC_EXAMPLE_H

/*
 * Fixed AES-256 test vector shared by the phase 1 simulation and the
 * phase 2 processes. 32 bytes, written as 64 hex digits.
 */

#include "pqc_crypto.h"

#include <stddef.h>
#include <stdint.h>

#define PQC_AES_KEY_LEN 32u
#define PQC_AES_HEX_LEN 64u

static const char pqc_example_aes_hex[PQC_AES_HEX_LEN + 1u] =
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

static const uint8_t pqc_example_aes_key[PQC_AES_KEY_LEN] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
};

_Static_assert(sizeof(pqc_example_aes_hex) == PQC_AES_HEX_LEN + 1u,
               "example hex length");
_Static_assert(sizeof(pqc_example_aes_key) == PQC_AES_KEY_LEN,
               "example key length");

static inline int pqc_hex_nibble(uint8_t c, uint8_t *out)
{
    if (c >= (uint8_t)'0' && c <= (uint8_t)'9') {
        *out = (uint8_t)(c - (uint8_t)'0');
        return 0;
    }
    if (c >= (uint8_t)'a' && c <= (uint8_t)'f') {
        *out = (uint8_t)(c - (uint8_t)'a' + 10u);
        return 0;
    }
    if (c >= (uint8_t)'A' && c <= (uint8_t)'F') {
        *out = (uint8_t)(c - (uint8_t)'A' + 10u);
        return 0;
    }
    return -1;
}

static inline int pqc_hex_decode(const uint8_t *hex, size_t hex_len,
                                 uint8_t *out, size_t out_len)
{
    size_t i;

    if (hex == NULL || out == NULL) {
        return PQC_ERR_ARG;
    }
    if (out_len > (SIZE_MAX / 2u) || hex_len != out_len * 2u) {
        return PQC_ERR_SIZE;
    }
    for (i = 0; i < out_len; i++) {
        uint8_t hi = 0;
        uint8_t lo = 0;

        if (pqc_hex_nibble(hex[i * 2u], &hi) != 0 ||
            pqc_hex_nibble(hex[i * 2u + 1u], &lo) != 0) {
            pqc_cleanse(out, out_len);
            return PQC_ERR_PROTO;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return PQC_OK;
}

#endif
