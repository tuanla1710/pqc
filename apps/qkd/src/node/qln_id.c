/* SPDX-License-Identifier: MIT */
#include "qln.h"

#include "pqc.h"

#include <string.h>

static int kind_ok(uint8_t kind)
{
    switch (kind) {
    case QLN_KIND_KME:
    case QLN_KIND_NODE:
    case QLN_KIND_SAE:
    case QLN_KIND_APP:
    case QLN_KIND_QKMS:
    case QLN_KIND_DEVICE:
    case QLN_KIND_OPERATOR:
        return 1;
    default:
        return 0;
    }
}

static int kind_has_local(uint8_t kind)
{
    return kind == QLN_KIND_SAE || kind == QLN_KIND_APP;
}

static char kind_prefix(uint8_t kind)
{
    switch (kind) {
    case QLN_KIND_KME:
        return 'k';
    case QLN_KIND_NODE:
        return 'n';
    case QLN_KIND_SAE:
        return 's';
    case QLN_KIND_APP:
        return 'a';
    case QLN_KIND_QKMS:
        return 'q';
    case QLN_KIND_DEVICE:
        return 'd';
    case QLN_KIND_OPERATOR:
        return 'o';
    default:
        return 0;
    }
}

static int prefix_kind(char c, uint8_t *kind)
{
    switch (c) {
    case 'k':
        *kind = QLN_KIND_KME;
        return QLN_OK;
    case 'n':
        *kind = QLN_KIND_NODE;
        return QLN_OK;
    case 's':
        *kind = QLN_KIND_SAE;
        return QLN_OK;
    case 'a':
        *kind = QLN_KIND_APP;
        return QLN_OK;
    case 'q':
        *kind = QLN_KIND_QKMS;
        return QLN_OK;
    case 'd':
        *kind = QLN_KIND_DEVICE;
        return QLN_OK;
    case 'o':
        *kind = QLN_KIND_OPERATOR;
        return QLN_OK;
    default:
        return QLN_ERR_ARG;
    }
}

static int hex_nibble(char c, unsigned *out)
{
    if (c >= '0' && c <= '9') {
        *out = (unsigned)(c - '0');
        return QLN_OK;
    }
    if (c >= 'a' && c <= 'f') {
        *out = (unsigned)(c - 'a') + 10u;
        return QLN_OK;
    }
    if (c >= 'A' && c <= 'F') {
        *out = (unsigned)(c - 'A') + 10u;
        return QLN_OK;
    }
    return QLN_ERR_ARG;
}

static char hex_digit(unsigned v)
{
    v &= 0x0fu;
    if (v < 10u) {
        return (char)('0' + v);
    }
    return (char)('a' + (v - 10u));
}

static int take_hex(const char **p, const char *end, size_t nbytes, uint8_t *dst)
{
    size_t i;

    if (*p > end || (size_t)(end - *p) < nbytes * 2u) {
        return QLN_ERR_ARG;
    }
    for (i = 0; i < nbytes; i++) {
        unsigned hi;
        unsigned lo;

        if (hex_nibble((*p)[0], &hi) != QLN_OK || hex_nibble((*p)[1], &lo) != QLN_OK) {
            return QLN_ERR_ARG;
        }
        dst[i] = (uint8_t)((hi << 4) | lo);
        *p += 2;
    }
    return QLN_OK;
}

static int expect_dot(const char **p, const char *end)
{
    if (*p >= end || **p != '.') {
        return QLN_ERR_ARG;
    }
    (*p)++;
    return QLN_OK;
}

static uint16_t load16(const uint8_t *p)
{
    return (uint16_t)(((unsigned)p[0] << 8) | (unsigned)p[1]);
}

static void store16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void store32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static int local_ok(uint8_t kind, uint16_t local_no)
{
    if (kind_has_local(kind)) {
        return local_no != 0u ? QLN_OK : QLN_ERR_ARG;
    }
    return local_no == 0u ? QLN_OK : QLN_ERR_ARG;
}

int qln_id_pack(qln_id *out, uint8_t kind, uint16_t network, uint32_t number,
                uint16_t local_no, const uint8_t tag[QLN_ID_TAG_LEN])
{
    if (out == NULL || tag == NULL || !kind_ok(kind) || local_ok(kind, local_no) != QLN_OK) {
        return QLN_ERR_ARG;
    }
    memset(out, 0, sizeof(*out));
    out->b[0] = kind;
    out->b[1] = QLN_ID_FORMAT;
    store16(out->b + 2, network);
    store32(out->b + 4, number);
    store16(out->b + 8, local_no);
    memcpy(out->b + 10, tag, QLN_ID_TAG_LEN);
    return QLN_OK;
}

int qln_id_parse(qln_id *out, const char *text, size_t len)
{
    const char *p;
    const char *end;
    uint8_t kind = 0;
    uint8_t raw[QLN_ID_LEN];
    uint16_t local_no;
    int rc;

    if (out == NULL || text == NULL || len < 2u) {
        return QLN_ERR_ARG;
    }
    if (text[1] != ':') {
        return QLN_ERR_ARG;
    }
    rc = prefix_kind(text[0], &kind);
    if (rc != QLN_OK) {
        return rc;
    }
    p = text + 2;
    end = text + len;
    memset(raw, 0, sizeof(raw));
    raw[0] = kind;
    raw[1] = QLN_ID_FORMAT;
    rc = take_hex(&p, end, 2u, raw + 2);
    if (rc != QLN_OK || expect_dot(&p, end) != QLN_OK) {
        return QLN_ERR_ARG;
    }
    rc = take_hex(&p, end, 4u, raw + 4);
    if (rc != QLN_OK) {
        return rc;
    }
    if (kind_has_local(kind)) {
        if (expect_dot(&p, end) != QLN_OK) {
            return QLN_ERR_ARG;
        }
        rc = take_hex(&p, end, 2u, raw + 8);
        if (rc != QLN_OK) {
            return rc;
        }
    }
    if (expect_dot(&p, end) != QLN_OK) {
        return QLN_ERR_ARG;
    }
    rc = take_hex(&p, end, QLN_ID_TAG_LEN, raw + 10);
    if (rc != QLN_OK || p != end) {
        return QLN_ERR_ARG;
    }
    local_no = load16(raw + 8);
    if (local_ok(kind, local_no) != QLN_OK) {
        return QLN_ERR_ARG;
    }
    memcpy(out->b, raw, QLN_ID_LEN);
    return QLN_OK;
}

static int put_char(char *dst, size_t cap, size_t *n, char c)
{
    if (*n + 1u >= cap) {
        return QLN_ERR_SIZE;
    }
    dst[(*n)++] = c;
    return QLN_OK;
}

static int put_hex(char *dst, size_t cap, size_t *n, const uint8_t *src, size_t nbytes)
{
    size_t i;

    for (i = 0; i < nbytes; i++) {
        if (put_char(dst, cap, n, hex_digit((unsigned)src[i] >> 4)) != QLN_OK ||
            put_char(dst, cap, n, hex_digit((unsigned)src[i] & 0x0fu)) != QLN_OK) {
            return QLN_ERR_SIZE;
        }
    }
    return QLN_OK;
}

int qln_id_format(const qln_id *id, char *dst, size_t dst_len)
{
    char tmp[QLN_ID_TEXT_MAX];
    size_t n = 0;
    char prefix;
    uint16_t local_no;

    if (id == NULL || dst == NULL || dst_len == 0u) {
        return QLN_ERR_ARG;
    }
    if (!kind_ok(id->b[0]) || id->b[1] != QLN_ID_FORMAT) {
        return QLN_ERR_ARG;
    }
    local_no = load16(id->b + 8);
    if (local_ok(id->b[0], local_no) != QLN_OK) {
        return QLN_ERR_ARG;
    }
    prefix = kind_prefix(id->b[0]);
    if (put_char(tmp, sizeof(tmp), &n, prefix) != QLN_OK ||
        put_char(tmp, sizeof(tmp), &n, ':') != QLN_OK ||
        put_hex(tmp, sizeof(tmp), &n, id->b + 2, 2u) != QLN_OK ||
        put_char(tmp, sizeof(tmp), &n, '.') != QLN_OK ||
        put_hex(tmp, sizeof(tmp), &n, id->b + 4, 4u) != QLN_OK) {
        return QLN_ERR_SIZE;
    }
    if (kind_has_local(id->b[0])) {
        if (put_char(tmp, sizeof(tmp), &n, '.') != QLN_OK ||
            put_hex(tmp, sizeof(tmp), &n, id->b + 8, 2u) != QLN_OK) {
            return QLN_ERR_SIZE;
        }
    }
    if (put_char(tmp, sizeof(tmp), &n, '.') != QLN_OK ||
        put_hex(tmp, sizeof(tmp), &n, id->b + 10, QLN_ID_TAG_LEN) != QLN_OK) {
        return QLN_ERR_SIZE;
    }
    if (n + 1u > dst_len) {
        return QLN_ERR_SIZE;
    }
    memcpy(dst, tmp, n);
    dst[n] = '\0';
    return QLN_OK;
}

int qln_id_cmp(const qln_id *a, const qln_id *b)
{
    if (a == NULL || b == NULL) {
        return 0;
    }
    return memcmp(a->b, b->b, QLN_ID_LEN);
}

static int uuid_bits_ok(const uint8_t id[QLN_UUID_LEN])
{
    size_t i;
    int any = 0;

    for (i = 0; i < QLN_UUID_LEN; i++) {
        if (id[i] != 0u) {
            any = 1;
            break;
        }
    }
    if (!any) {
        return QLN_ERR_ARG;
    }
    if ((id[6] & 0xf0u) != 0x40u) {
        return QLN_ERR_ARG;
    }
    if ((id[8] & 0xc0u) != 0x80u) {
        return QLN_ERR_ARG;
    }
    return QLN_OK;
}

int qln_key_id_draw(uint8_t out[QLN_UUID_LEN])
{
    int rc;

    if (out == NULL) {
        return QLN_ERR_ARG;
    }
    rc = pqc_random(out, QLN_UUID_LEN);
    if (rc != PQC_OK) {
        pqc_cleanse(out, QLN_UUID_LEN);
        return QLN_ERR_STATE;
    }
    out[6] = (uint8_t)((out[6] & 0x0fu) | 0x40u);
    out[8] = (uint8_t)((out[8] & 0x3fu) | 0x80u);
    return QLN_OK;
}

int qln_key_id_accept(const uint8_t id[QLN_UUID_LEN])
{
    if (id == NULL) {
        return QLN_ERR_ARG;
    }
    return uuid_bits_ok(id);
}

int qln_key_id_format(const uint8_t id[QLN_UUID_LEN], char *dst, size_t dst_len)
{
    static const int hyphen_at[4] = {8, 13, 18, 23};
    char tmp[QLN_UUID_TEXT_LEN + 1u];
    size_t n = 0;
    size_t byte = 0;
    int h = 0;

    if (id == NULL || dst == NULL || uuid_bits_ok(id) != QLN_OK) {
        return QLN_ERR_ARG;
    }
    while (n < QLN_UUID_TEXT_LEN) {
        if (h < 4 && (int)n == hyphen_at[h]) {
            tmp[n++] = '-';
            h++;
            continue;
        }
        tmp[n++] = hex_digit((unsigned)id[byte] >> 4);
        tmp[n++] = hex_digit((unsigned)id[byte] & 0x0fu);
        byte++;
    }
    if (n + 1u > dst_len) {
        return QLN_ERR_SIZE;
    }
    memcpy(dst, tmp, n);
    dst[n] = '\0';
    return QLN_OK;
}

int qln_key_id_parse(uint8_t out[QLN_UUID_LEN], const char *text, size_t len)
{
    static const size_t hyphen_at[4] = {8u, 13u, 18u, 23u};
    uint8_t raw[QLN_UUID_LEN];
    size_t i;
    size_t byte = 0;
    size_t h = 0;

    if (out == NULL || text == NULL || len != QLN_UUID_TEXT_LEN) {
        return QLN_ERR_ARG;
    }
    i = 0;
    while (i < len) {
        unsigned hi;
        unsigned lo;

        if (h < 4u && i == hyphen_at[h]) {
            if (text[i] != '-') {
                return QLN_ERR_ARG;
            }
            h++;
            i++;
            continue;
        }
        if (byte >= QLN_UUID_LEN || i + 1u >= len) {
            return QLN_ERR_ARG;
        }
        if (hex_nibble(text[i], &hi) != QLN_OK || hex_nibble(text[i + 1u], &lo) != QLN_OK) {
            return QLN_ERR_ARG;
        }
        raw[byte] = (uint8_t)((hi << 4) | lo);
        byte++;
        i += 2u;
    }
    if (byte != QLN_UUID_LEN || h != 4u || uuid_bits_ok(raw) != QLN_OK) {
        return QLN_ERR_ARG;
    }
    memcpy(out, raw, QLN_UUID_LEN);
    return QLN_OK;
}
