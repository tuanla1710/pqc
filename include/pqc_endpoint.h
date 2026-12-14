#ifndef PQC_ENDPOINT_H
#define PQC_ENDPOINT_H

/*
 * Two endpoints. Point B owns a long-term ML-DSA identity. Point A is given
 * only the public half, out of band (factory provisioning). Each session
 * uses a fresh ML-KEM-768 key from B.
 *
 * The work buffer is caller-owned BSS. Handshake functions borrow it and
 * do not keep a pointer to it.
 *
 * Zero pqc_point_b before the first pqc_point_b_init. After that, call
 * pqc_point_b_reset to drop a session; the identity pointer stays.
 */

#include "pqc_channel.h"
#include "pqc_crypto.h"
#include "pqc_err.h"
#include "pqc_sizes.h"

#include <stddef.h>
#include <stdint.h>

typedef struct pqc_work {
    uint8_t bytes[PQC_WORK_LEN];
} pqc_work;

typedef enum pqc_a_state {
    PQC_A_IDLE = 0,
    PQC_A_WAIT_OFFER,
    PQC_A_ESTABLISHED
} pqc_a_state;

typedef enum pqc_b_state {
    PQC_B_IDLE = 0,
    PQC_B_WAIT_ACCEPT,
    PQC_B_ESTABLISHED
} pqc_b_state;

typedef struct pqc_point_a {
    pqc_a_state state;
    const uint8_t *peer_pub;
    size_t peer_pub_len;
    uint8_t nonce_a[PQC_NONCE_LEN];
    uint8_t nonce_b[PQC_NONCE_LEN];
    uint8_t key_a2b[PQC_AEAD_KEY_LEN];
    uint8_t key_b2a[PQC_AEAD_KEY_LEN];
    uint8_t iv_a2b[PQC_AEAD_IV_LEN];
    uint8_t iv_b2a[PQC_AEAD_IV_LEN];
    uint8_t seq_out;
    uint8_t seq_in;
    int keys_ready;
} pqc_point_a;

typedef struct pqc_point_b {
    pqc_b_state state;
    pqc_identity *identity;
    pqc_kem *kem;
    uint8_t nonce_a[PQC_NONCE_LEN];
    uint8_t nonce_b[PQC_NONCE_LEN];
    uint8_t key_a2b[PQC_AEAD_KEY_LEN];
    uint8_t key_b2a[PQC_AEAD_KEY_LEN];
    uint8_t iv_a2b[PQC_AEAD_IV_LEN];
    uint8_t iv_b2a[PQC_AEAD_IV_LEN];
    uint8_t seq_out;
    uint8_t seq_in;
    int keys_ready;
} pqc_point_b;

int pqc_point_a_init(pqc_point_a *point,
                     const uint8_t *peer_pub, size_t peer_pub_len);
void pqc_point_a_reset(pqc_point_a *point);

int pqc_point_b_init(pqc_point_b *point, pqc_identity *identity);
void pqc_point_b_reset(pqc_point_b *point);

int pqc_point_a_send_hello(pqc_point_a *point, pqc_pipe *tx);
int pqc_point_b_on_hello(pqc_point_b *point, pqc_pipe *rx, pqc_pipe *tx,
                         pqc_work *work);
int pqc_point_a_on_offer(pqc_point_a *point, pqc_pipe *rx, pqc_pipe *tx,
                         pqc_work *work);
int pqc_point_b_on_accept(pqc_point_b *point, pqc_pipe *rx, pqc_work *work);

int pqc_point_a_send_data(pqc_point_a *point, pqc_pipe *tx, pqc_work *work,
                          const uint8_t *plain, size_t plain_len);
int pqc_point_b_send_data(pqc_point_b *point, pqc_pipe *tx, pqc_work *work,
                          const uint8_t *plain, size_t plain_len);
int pqc_point_a_recv_data(pqc_point_a *point, pqc_pipe *rx,
                          uint8_t *plain, size_t plain_cap, size_t *plain_len);
int pqc_point_b_recv_data(pqc_point_b *point, pqc_pipe *rx,
                          uint8_t *plain, size_t plain_cap, size_t *plain_len);

#endif
