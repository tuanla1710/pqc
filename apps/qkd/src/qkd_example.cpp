/* SPDX-License-Identifier: MIT */
#include "qln.h"

#include <cstdio>
#include <cstdint>
#include <cstring>

extern "C" {
int pqc_sha256(const uint8_t *msg, size_t len, uint8_t out[32]);
int pqc_hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                    const uint8_t *salt, size_t salt_len,
                    const uint8_t *info, size_t info_len,
                    uint8_t *out, size_t out_len);
void pqc_cleanse(void *ptr, size_t len);
}

static int g_fail;

static void expect(const char *id, int rc, int want)
{
    if (rc == want) {
        std::printf("PASS %s\n", id);
        return;
    }
    std::printf("FAIL %s %d\n", id, rc);
    g_fail = rc == QLN_OK ? 1 : rc;
}

static int round_trip(const char *text)
{
    qln_id id;
    qln_id again;
    char buf[QLN_ID_TEXT_MAX];
    int rc;

    rc = qln_id_parse(&id, text, std::strlen(text));
    if (rc != QLN_OK) {
        return rc;
    }
    rc = qln_id_format(&id, buf, sizeof(buf));
    if (rc != QLN_OK) {
        return rc;
    }
    if (std::strcmp(buf, text) != 0) {
        return QLN_ERR_STATE;
    }
    rc = qln_id_parse(&again, buf, std::strlen(buf));
    if (rc != QLN_OK) {
        return rc;
    }
    if (qln_id_cmp(&id, &again) != 0) {
        return QLN_ERR_STATE;
    }
    return QLN_OK;
}

static int check_ids(void)
{
    static const char *texts[] = {
        "k:0001.00000001.c0ffee000001",
        "n:0001.00000001.a10000000001",
        "s:0001.00000001.0003.b10103000000",
        "a:0001.00000001.0001.a10000000001",
        "q:0001.00000001.a40000000001",
        "d:0001.00000001.a50000000001",
        "o:0001.00000001.a60000000001"
    };
    qln_id id;
    size_t i;
    int rc;

    for (i = 0; i < sizeof(texts) / sizeof(texts[0]); i++) {
        rc = round_trip(texts[i]);
        if (rc != QLN_OK) {
            return rc;
        }
    }
    rc = qln_id_parse(&id, "s:0001.00000001.0003.b101030000",
                      std::strlen("s:0001.00000001.0003.b101030000"));
    if (rc == QLN_OK) {
        return QLN_ERR_STATE;
    }
    rc = qln_id_parse(&id, "n:0001.00000001.0001.a10000000001",
                      std::strlen("n:0001.00000001.0001.a10000000001"));
    if (rc == QLN_OK) {
        return QLN_ERR_STATE;
    }
    rc = qln_id_parse(&id, "x:0001.00000001.a10000000001",
                      std::strlen("x:0001.00000001.a10000000001"));
    if (rc == QLN_OK) {
        return QLN_ERR_STATE;
    }
    return QLN_OK;
}

static int check_uuid(void)
{
    uint8_t id[QLN_UUID_LEN];
    uint8_t back[QLN_UUID_LEN];
    char text[QLN_UUID_TEXT_LEN + 1u];
    char upper[QLN_UUID_TEXT_LEN + 1u];
    size_t i;
    int rc;

    rc = qln_key_id_draw(id);
    if (rc != QLN_OK || qln_key_id_accept(id) != QLN_OK) {
        return rc == QLN_OK ? QLN_ERR_STATE : rc;
    }
    rc = qln_key_id_format(id, text, sizeof(text));
    if (rc != QLN_OK) {
        return rc;
    }
    rc = qln_key_id_parse(back, text, QLN_UUID_TEXT_LEN);
    if (rc != QLN_OK || std::memcmp(id, back, QLN_UUID_LEN) != 0) {
        pqc_cleanse(id, sizeof(id));
        return rc == QLN_OK ? QLN_ERR_STATE : rc;
    }
    for (i = 0; i < QLN_UUID_TEXT_LEN; i++) {
        char c = text[i];
        if (c >= 'a' && c <= 'f') {
            upper[i] = (char)(c - 'a' + 'A');
        } else {
            upper[i] = c;
        }
    }
    upper[QLN_UUID_TEXT_LEN] = '\0';
    rc = qln_key_id_parse(back, upper, QLN_UUID_TEXT_LEN);
    if (rc != QLN_OK) {
        pqc_cleanse(id, sizeof(id));
        return rc;
    }
    id[6] = (uint8_t)(id[6] & 0x0fu);
    if (qln_key_id_accept(id) == QLN_OK) {
        pqc_cleanse(id, sizeof(id));
        return QLN_ERR_STATE;
    }
    std::memset(id, 0, sizeof(id));
    if (qln_key_id_accept(id) == QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (qln_key_id_parse(back, "00000000-0000-0000-0000-000000000000",
                         QLN_UUID_TEXT_LEN) == QLN_OK) {
        return QLN_ERR_STATE;
    }
    text[8] = '0';
    text[7] = '-';
    if (qln_key_id_parse(back, text, QLN_UUID_TEXT_LEN) == QLN_OK) {
        pqc_cleanse(id, sizeof(id));
        return QLN_ERR_STATE;
    }
    pqc_cleanse(id, sizeof(id));
    pqc_cleanse(back, sizeof(back));
    return QLN_OK;
}

static int check_hash(void)
{
    static const uint8_t empty[32] = {
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8,
        0x99, 0x6f, 0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
        0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55
    };
    uint8_t dig[32];
    uint8_t a[32];
    uint8_t b[32];
    uint8_t ikm[32];
    int rc;

    std::memset(ikm, 0x11, sizeof(ikm));
    rc = pqc_sha256(NULL, 0, dig);
    if (rc != 0 || std::memcmp(dig, empty, sizeof(dig)) != 0) {
        pqc_cleanse(dig, sizeof(dig));
        return QLN_ERR_STATE;
    }
    rc = pqc_hkdf_sha256(ikm, sizeof(ikm), ikm, sizeof(ikm),
                         (const uint8_t *)"QLS1-PA-v1", 11, a, sizeof(a));
    if (rc != 0) {
        return QLN_ERR_STATE;
    }
    rc = pqc_hkdf_sha256(ikm, sizeof(ikm), ikm, sizeof(ikm),
                         (const uint8_t *)"QLS1-PA-v1", 11, b, sizeof(b));
    if (rc != 0 || std::memcmp(a, b, sizeof(a)) != 0) {
        pqc_cleanse(a, sizeof(a));
        pqc_cleanse(b, sizeof(b));
        return QLN_ERR_STATE;
    }
    rc = pqc_hkdf_sha256(ikm, sizeof(ikm), ikm, sizeof(ikm),
                         (const uint8_t *)"QLS1-PA-v2", 11, b, sizeof(b));
    if (rc != 0 || std::memcmp(a, b, sizeof(a)) == 0) {
        pqc_cleanse(a, sizeof(a));
        pqc_cleanse(b, sizeof(b));
        return QLN_ERR_STATE;
    }
    pqc_cleanse(dig, sizeof(dig));
    pqc_cleanse(a, sizeof(a));
    pqc_cleanse(b, sizeof(b));
    pqc_cleanse(ikm, sizeof(ikm));
    return QLN_OK;
}

static int check_layout(void)
{
    if (qln_commission_init() != QLN_ERR_PHASE || qln_pipe_init() != QLN_ERR_PHASE ||
        qln_session_init() != QLN_ERR_PHASE || qln_photon_init() != QLN_ERR_PHASE ||
        qln_sae_init() != QLN_ERR_PHASE || qln_kme_init() != QLN_ERR_PHASE ||
        qln_relay_init() != QLN_ERR_PHASE || qln_qkms_init() != QLN_ERR_PHASE) {
        return QLN_ERR_STATE;
    }
    return QLN_OK;
}

int main(void)
{
    expect("qln-id", check_ids(), QLN_OK);
    expect("qln-uuid", check_uuid(), QLN_OK);
    expect("pqc-sha256", check_hash(), QLN_OK);
    expect("qln-layout", check_layout(), QLN_OK);
    return g_fail == 0 ? 0 : g_fail;
}
