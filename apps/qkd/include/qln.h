/* SPDX-License-Identifier: MIT */
#ifndef QLN_H
#define QLN_H

/*
 * Public API of the QKD images. One header for the C node and for the
 * C++ KME and QKMS. Link libqln.a and liblightpqc.a.
 *
 * Profile P1 is compiled into the three images. A larger cap is a new image.
 * QLN_ERR_PHASE means the module is linked and its behavior belongs to a
 * later phase in docs/implementation.md.
 */

#include "qln_version.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QLN_MAX_NODE 32u
#define QLN_MAX_DEGREE 16u
#define QLN_MAX_LINK 4u
#define QLN_MAX_SAE 64u
#define QLN_MAX_BLOCK 4u
#define QLN_MAX_HOP 8u
#define QLN_MAX_KME 32u
#define QLN_MAX_OPERATOR 16u

#define QLN_KEY_LIFE 30u
#define QLN_SEQ_LIMIT (1u << 20)
#define QLN_SWITCH_MIN 5u
#define QLN_SWITCH_MAX 7200u
#define QLN_SWITCH_DEFAULT 60u

#define QLN_PHOTON_COUNT 2048u
#define QLN_TLS_GROUP_X25519MLKEM768 4588u
#define QLN_TLS_SCHEME_MLDSA65 0x0905u

#define QLN_ID_LEN 16u
#define QLN_ID_TAG_LEN 6u
#define QLN_ID_TEXT_MAX 40u
#define QLN_UUID_LEN 16u
#define QLN_UUID_TEXT_LEN 36u

#define QLN_KIND_KME 0xA0u
#define QLN_KIND_NODE 0xA1u
#define QLN_KIND_SAE 0xA2u
#define QLN_KIND_APP 0xA3u
#define QLN_KIND_QKMS 0xA4u
#define QLN_KIND_DEVICE 0xA5u
#define QLN_KIND_OPERATOR 0xA6u
#define QLN_ID_FORMAT 0x01u

enum qln_status {
    QLN_OK = 0,
    QLN_ERR_ARG = 1,
    QLN_ERR_SIZE = 4,
    QLN_ERR_STATE = 7,
    QLN_ERR_PHASE = 20
};

typedef struct qln_id {
    uint8_t b[QLN_ID_LEN];
} qln_id;

const char *qln_version(void);

int qln_id_pack(qln_id *out, uint8_t kind, uint16_t network, uint32_t number,
                uint16_t local_no, const uint8_t tag[QLN_ID_TAG_LEN]);
int qln_id_parse(qln_id *out, const char *text, size_t len);
int qln_id_format(const qln_id *id, char *dst, size_t dst_len);
int qln_id_cmp(const qln_id *a, const qln_id *b);

int qln_key_id_draw(uint8_t out[QLN_UUID_LEN]);
int qln_key_id_accept(const uint8_t id[QLN_UUID_LEN]);
int qln_key_id_format(const uint8_t id[QLN_UUID_LEN], char *dst, size_t dst_len);
int qln_key_id_parse(uint8_t out[QLN_UUID_LEN], const char *text, size_t len);

int qln_commission_init(void);
int qln_pipe_init(void);
int qln_session_init(void);
int qln_photon_init(void);
int qln_sae_init(void);

int qln_kme_init(void);
int qln_relay_init(void);
int qln_qkms_init(void);

#ifdef __cplusplus
}
#endif

#endif
