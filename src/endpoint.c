#include "pqc_endpoint.h"

#include <string.h>

static int offer_transcript(uint8_t *dst, size_t dst_len,
                            const uint8_t *kem_pub,
                            const uint8_t *nonce_a,
                            const uint8_t *nonce_b)
{
    uint8_t *p;

    if (dst == NULL || kem_pub == NULL || nonce_a == NULL || nonce_b == NULL) {
        return PQC_ERR_ARG;
    }
    if (dst_len < PQC_TRANSCRIPT_LEN) {
        return PQC_ERR_SIZE;
    }
    p = dst;
    memcpy(p, PQC_OFFER_LABEL, PQC_OFFER_LABEL_LEN);
    p += PQC_OFFER_LABEL_LEN;
    memcpy(p, nonce_a, PQC_NONCE_LEN);
    p += PQC_NONCE_LEN;
    memcpy(p, nonce_b, PQC_NONCE_LEN);
    p += PQC_NONCE_LEN;
    memcpy(p, kem_pub, PQC_KEM_PUB_LEN);
    return PQC_OK;
}

static void wipe_keys_a(pqc_point_a *point)
{
    pqc_cleanse(point->nonce_a, sizeof(point->nonce_a));
    pqc_cleanse(point->nonce_b, sizeof(point->nonce_b));
    pqc_cleanse(point->key_a2b, sizeof(point->key_a2b));
    pqc_cleanse(point->key_b2a, sizeof(point->key_b2a));
    pqc_cleanse(point->iv_a2b, sizeof(point->iv_a2b));
    pqc_cleanse(point->iv_b2a, sizeof(point->iv_b2a));
    point->seq_out = 0;
    point->seq_in = 0;
    point->keys_ready = 0;
}

static void wipe_keys_b(pqc_point_b *point)
{
    pqc_cleanse(point->nonce_a, sizeof(point->nonce_a));
    pqc_cleanse(point->nonce_b, sizeof(point->nonce_b));
    pqc_cleanse(point->key_a2b, sizeof(point->key_a2b));
    pqc_cleanse(point->key_b2a, sizeof(point->key_b2a));
    pqc_cleanse(point->iv_a2b, sizeof(point->iv_a2b));
    pqc_cleanse(point->iv_b2a, sizeof(point->iv_b2a));
    point->seq_out = 0;
    point->seq_in = 0;
    point->keys_ready = 0;
}

static void iv_for_seq(uint8_t iv[PQC_AEAD_IV_LEN],
                       const uint8_t base[PQC_AEAD_IV_LEN], uint8_t seq)
{
    memcpy(iv, base, PQC_AEAD_IV_LEN);
    iv[PQC_AEAD_IV_LEN - 1u] = (uint8_t)(iv[PQC_AEAD_IV_LEN - 1u] ^ seq);
}

static int install_keys(uint8_t key_a2b[PQC_AEAD_KEY_LEN],
                        uint8_t key_b2a[PQC_AEAD_KEY_LEN],
                        uint8_t iv_a2b[PQC_AEAD_IV_LEN],
                        uint8_t iv_b2a[PQC_AEAD_IV_LEN],
                        uint8_t *seq_out, uint8_t *seq_in, int *keys_ready,
                        const uint8_t ss[PQC_KEM_SS_LEN],
                        const uint8_t nonce_a[PQC_NONCE_LEN],
                        const uint8_t nonce_b[PQC_NONCE_LEN])
{
    int rc;

    rc = pqc_derive_session(ss, nonce_a, nonce_b,
                            key_a2b, key_b2a, iv_a2b, iv_b2a);
    if (rc != PQC_OK) {
        return rc;
    }
    *seq_out = 0;
    *seq_in = 0;
    *keys_ready = 1;
    return PQC_OK;
}

int pqc_point_a_init(pqc_point_a *point,
                     const uint8_t *peer_pub, size_t peer_pub_len)
{
    if (point == NULL || peer_pub == NULL || peer_pub_len != PQC_DSA_PUB_LEN) {
        return PQC_ERR_ARG;
    }
    pqc_cleanse(point, sizeof(*point));
    point->peer_pub = peer_pub;
    point->peer_pub_len = peer_pub_len;
    point->state = PQC_A_IDLE;
    return PQC_OK;
}

void pqc_point_a_reset(pqc_point_a *point)
{
    const uint8_t *pub;
    size_t pub_len;

    if (point == NULL) {
        return;
    }
    pub = point->peer_pub;
    pub_len = point->peer_pub_len;
    pqc_cleanse(point, sizeof(*point));
    point->peer_pub = pub;
    point->peer_pub_len = pub_len;
    point->state = PQC_A_IDLE;
}

int pqc_point_b_init(pqc_point_b *point, pqc_identity *identity)
{
    if (point == NULL || identity == NULL) {
        return PQC_ERR_ARG;
    }
    /* Caller zeroed `point` before the first init. */
    point->identity = identity;
    point->kem = NULL;
    point->state = PQC_B_IDLE;
    point->keys_ready = 0;
    point->seq_out = 0;
    point->seq_in = 0;
    return PQC_OK;
}

void pqc_point_b_reset(pqc_point_b *point)
{
    pqc_identity *identity;

    if (point == NULL) {
        return;
    }
    identity = point->identity;
    pqc_kem_free(point->kem);
    pqc_cleanse(point, sizeof(*point));
    point->identity = identity;
    point->kem = NULL;
    point->state = PQC_B_IDLE;
}

int pqc_point_a_send_hello(pqc_point_a *point, pqc_pipe *tx)
{
    int rc;

    if (point == NULL || tx == NULL) {
        return PQC_ERR_ARG;
    }
    if (point->state != PQC_A_IDLE || point->peer_pub == NULL) {
        return PQC_ERR_STATE;
    }
    wipe_keys_a(point);
    rc = pqc_random(point->nonce_a, PQC_NONCE_LEN);
    if (rc != PQC_OK) {
        return rc;
    }
    rc = pqc_pipe_send(tx, PQC_MSG_HELLO, point->nonce_a, PQC_HELLO_LEN);
    if (rc != PQC_OK) {
        wipe_keys_a(point);
        return rc;
    }
    point->state = PQC_A_WAIT_OFFER;
    return PQC_OK;
}

int pqc_point_b_on_hello(pqc_point_b *point, pqc_pipe *rx, pqc_pipe *tx,
                         pqc_work *work)
{
    uint8_t type = 0;
    const uint8_t *payload = NULL;
    size_t payload_len = 0;
    size_t pub_len;
    size_t sig_len;
    int rc;

    if (point == NULL || point->identity == NULL || rx == NULL || tx == NULL ||
        work == NULL) {
        return PQC_ERR_ARG;
    }
    if (point->state != PQC_B_IDLE) {
        return PQC_ERR_STATE;
    }

    rc = pqc_pipe_peek(rx, &type, &payload, &payload_len);
    if (rc != PQC_OK) {
        return rc;
    }
    if (type != PQC_MSG_HELLO || payload_len != PQC_HELLO_LEN) {
        pqc_pipe_consume(rx);
        return PQC_ERR_PROTO;
    }
    memcpy(point->nonce_a, payload, PQC_NONCE_LEN);
    pqc_pipe_consume(rx);

    rc = pqc_kem_generate(&point->kem);
    if (rc != PQC_OK) {
        goto fail;
    }
    pub_len = PQC_KEM_PUB_LEN;
    rc = pqc_kem_export_pub(point->kem, work->bytes, &pub_len);
    if (rc != PQC_OK) {
        goto fail;
    }
    rc = pqc_random(point->nonce_b, PQC_NONCE_LEN);
    if (rc != PQC_OK) {
        goto fail;
    }
    memcpy(work->bytes + PQC_KEM_PUB_LEN, point->nonce_b, PQC_NONCE_LEN);
    rc = offer_transcript(work->bytes + PQC_OFFER_LEN, PQC_TRANSCRIPT_LEN,
                          work->bytes, point->nonce_a, point->nonce_b);
    if (rc != PQC_OK) {
        goto fail;
    }
    sig_len = PQC_DSA_SIG_LEN;
    rc = pqc_identity_sign(point->identity,
                           work->bytes + PQC_OFFER_LEN, PQC_TRANSCRIPT_LEN,
                           work->bytes + PQC_KEM_PUB_LEN + PQC_NONCE_LEN,
                           &sig_len);
    if (rc != PQC_OK) {
        goto fail;
    }
    rc = pqc_pipe_send(tx, PQC_MSG_OFFER, work->bytes, PQC_OFFER_LEN);
    if (rc != PQC_OK) {
        goto fail;
    }
    point->state = PQC_B_WAIT_ACCEPT;
    return PQC_OK;
fail:
    pqc_kem_free(point->kem);
    point->kem = NULL;
    wipe_keys_b(point);
    point->state = PQC_B_IDLE;
    return rc;
}

int pqc_point_a_on_offer(pqc_point_a *point, pqc_pipe *rx, pqc_pipe *tx,
                         pqc_work *work)
{
    uint8_t type = 0;
    const uint8_t *payload = NULL;
    size_t payload_len = 0;
    uint8_t ss[PQC_KEM_SS_LEN];
    uint8_t *ct;
    size_t ct_len;
    size_t ss_len;
    int have_ss = 0;
    int rc;

    if (point == NULL || rx == NULL || tx == NULL || work == NULL) {
        return PQC_ERR_ARG;
    }
    if (point->state != PQC_A_WAIT_OFFER || point->peer_pub == NULL) {
        return PQC_ERR_STATE;
    }

    rc = pqc_pipe_peek(rx, &type, &payload, &payload_len);
    if (rc != PQC_OK) {
        return rc;
    }
    if (type != PQC_MSG_OFFER || payload_len != PQC_OFFER_LEN) {
        pqc_pipe_consume(rx);
        wipe_keys_a(point);
        point->state = PQC_A_IDLE;
        return PQC_ERR_PROTO;
    }
    memcpy(work->bytes, payload, PQC_OFFER_LEN);
    pqc_pipe_consume(rx);

    rc = offer_transcript(work->bytes + PQC_OFFER_LEN, PQC_TRANSCRIPT_LEN,
                          work->bytes, point->nonce_a,
                          work->bytes + PQC_KEM_PUB_LEN);
    if (rc != PQC_OK) {
        goto fail;
    }
    rc = pqc_identity_verify(point->peer_pub, point->peer_pub_len,
                             work->bytes + PQC_OFFER_LEN, PQC_TRANSCRIPT_LEN,
                             work->bytes + PQC_KEM_PUB_LEN + PQC_NONCE_LEN,
                             PQC_DSA_SIG_LEN);
    if (rc != PQC_OK) {
        goto fail;
    }

    memcpy(point->nonce_b, work->bytes + PQC_KEM_PUB_LEN, PQC_NONCE_LEN);
    ct = work->bytes + PQC_OFFER_LEN;
    ct_len = PQC_KEM_CT_LEN;
    ss_len = PQC_KEM_SS_LEN;
    rc = pqc_kem_encapsulate(work->bytes, PQC_KEM_PUB_LEN, ct, &ct_len, ss, &ss_len);
    if (rc != PQC_OK) {
        goto fail;
    }
    have_ss = 1;
    rc = install_keys(point->key_a2b, point->key_b2a, point->iv_a2b, point->iv_b2a,
                      &point->seq_out, &point->seq_in, &point->keys_ready,
                      ss, point->nonce_a, point->nonce_b);
    if (rc != PQC_OK) {
        goto fail;
    }
    rc = pqc_pipe_send(tx, PQC_MSG_ACCEPT, ct, PQC_ACCEPT_LEN);
    if (rc != PQC_OK) {
        goto fail;
    }
    point->state = PQC_A_ESTABLISHED;
    pqc_cleanse(ss, sizeof(ss));
    return PQC_OK;
fail:
    if (have_ss) {
        pqc_cleanse(ss, sizeof(ss));
    }
    wipe_keys_a(point);
    point->state = PQC_A_IDLE;
    return rc;
}

int pqc_point_b_on_accept(pqc_point_b *point, pqc_pipe *rx, pqc_work *work)
{
    uint8_t type = 0;
    const uint8_t *payload = NULL;
    size_t payload_len = 0;
    uint8_t *ct;
    uint8_t ss[PQC_KEM_SS_LEN];
    size_t ss_len;
    int have_ss = 0;
    int rc;

    if (point == NULL || rx == NULL || work == NULL) {
        return PQC_ERR_ARG;
    }
    if (point->state != PQC_B_WAIT_ACCEPT || point->kem == NULL) {
        return PQC_ERR_STATE;
    }
    ct = work->bytes;

    rc = pqc_pipe_peek(rx, &type, &payload, &payload_len);
    if (rc != PQC_OK) {
        return rc;
    }
    if (type != PQC_MSG_ACCEPT || payload_len != PQC_ACCEPT_LEN) {
        pqc_pipe_consume(rx);
        rc = PQC_ERR_PROTO;
        goto fail;
    }
    memcpy(ct, payload, PQC_KEM_CT_LEN);
    pqc_pipe_consume(rx);

    ss_len = PQC_KEM_SS_LEN;
    rc = pqc_kem_decapsulate(point->kem, ct, PQC_KEM_CT_LEN, ss, &ss_len);
    if (rc != PQC_OK) {
        goto fail;
    }
    have_ss = 1;
    rc = install_keys(point->key_a2b, point->key_b2a, point->iv_a2b, point->iv_b2a,
                      &point->seq_out, &point->seq_in, &point->keys_ready,
                      ss, point->nonce_a, point->nonce_b);
    if (rc != PQC_OK) {
        goto fail;
    }
    pqc_kem_free(point->kem);
    point->kem = NULL;
    point->state = PQC_B_ESTABLISHED;
    pqc_cleanse(ss, sizeof(ss));
    pqc_cleanse(ct, PQC_KEM_CT_LEN);
    return PQC_OK;
fail:
    if (have_ss) {
        pqc_cleanse(ss, sizeof(ss));
    }
    pqc_cleanse(ct, PQC_KEM_CT_LEN);
    pqc_kem_free(point->kem);
    point->kem = NULL;
    wipe_keys_b(point);
    point->state = PQC_B_IDLE;
    return rc;
}

static int seal_and_send(uint8_t *seq_out, int keys_ready,
                         const uint8_t key[PQC_AEAD_KEY_LEN],
                         const uint8_t iv_base[PQC_AEAD_IV_LEN],
                         uint8_t dir, pqc_pipe *tx, pqc_work *work,
                         const uint8_t *plain, size_t plain_len)
{
    uint8_t seq;
    uint8_t iv[PQC_AEAD_IV_LEN];
    uint8_t aad[5];
    uint8_t *frame;
    uint8_t *ct;
    uint8_t *tag;
    int rc;

    if (seq_out == NULL || key == NULL || iv_base == NULL || tx == NULL || work == NULL) {
        return PQC_ERR_ARG;
    }
    if (plain_len > 0 && plain == NULL) {
        return PQC_ERR_ARG;
    }
    if (!keys_ready) {
        return PQC_ERR_STATE;
    }
    if (plain_len > PQC_MAX_PLAIN) {
        return PQC_ERR_SIZE;
    }
    if (*seq_out == 255u) {
        return PQC_ERR_STATE;
    }

    seq = (uint8_t)(*seq_out + 1u);
    frame = work->bytes;
    frame[0] = seq;
    frame[1] = dir;
    frame[2] = (uint8_t)(plain_len >> 8);
    frame[3] = (uint8_t)plain_len;
    ct = frame + PQC_DATA_HDR_LEN;
    tag = ct + plain_len;

    aad[0] = PQC_MSG_DATA;
    aad[1] = seq;
    aad[2] = dir;
    aad[3] = frame[2];
    aad[4] = frame[3];
    iv_for_seq(iv, iv_base, seq);

    rc = pqc_aead_seal(key, iv, aad, sizeof(aad), plain, plain_len, ct, tag);
    pqc_cleanse(iv, sizeof(iv));
    if (rc != PQC_OK) {
        return rc;
    }
    rc = pqc_pipe_send(tx, PQC_MSG_DATA, frame, PQC_DATA_HDR_LEN + plain_len + PQC_AEAD_TAG_LEN);
    if (rc != PQC_OK) {
        return rc;
    }
    *seq_out = seq;
    return PQC_OK;
}

static int open_frame(uint8_t *seq_in, int keys_ready,
                      const uint8_t key[PQC_AEAD_KEY_LEN],
                      const uint8_t iv_base[PQC_AEAD_IV_LEN],
                      uint8_t expect_dir, pqc_pipe *rx,
                      uint8_t *plain, size_t plain_cap, size_t *plain_len)
{
    uint8_t type = 0;
    const uint8_t *payload = NULL;
    size_t payload_n = 0;
    size_t n;
    uint8_t seq;
    uint8_t dir;
    uint8_t iv[PQC_AEAD_IV_LEN];
    uint8_t aad[5];
    int rc;

    if (seq_in == NULL || key == NULL || iv_base == NULL || rx == NULL || plain_len == NULL) {
        return PQC_ERR_ARG;
    }
    if (!keys_ready) {
        return PQC_ERR_STATE;
    }

    rc = pqc_pipe_peek(rx, &type, &payload, &payload_n);
    if (rc != PQC_OK) {
        return rc;
    }
    if (type != PQC_MSG_DATA || payload_n < PQC_DATA_HDR_LEN + PQC_AEAD_TAG_LEN) {
        pqc_pipe_consume(rx);
        return PQC_ERR_PROTO;
    }

    seq = payload[0];
    dir = payload[1];
    n = ((size_t)payload[2] << 8) | (size_t)payload[3];
    if (n > PQC_MAX_PLAIN || payload_n != PQC_DATA_HDR_LEN + n + PQC_AEAD_TAG_LEN) {
        pqc_pipe_consume(rx);
        return PQC_ERR_SIZE;
    }
    if (n > plain_cap || (n > 0 && plain == NULL)) {
        return PQC_ERR_SIZE;
    }
    if (dir != expect_dir) {
        pqc_pipe_consume(rx);
        return PQC_ERR_PROTO;
    }
    if (seq == 0 || *seq_in == 255u || seq != (uint8_t)(*seq_in + 1u)) {
        pqc_pipe_consume(rx);
        if (seq != 0 && seq <= *seq_in) {
            return PQC_ERR_REPLAY;
        }
        return PQC_ERR_STATE;
    }

    aad[0] = PQC_MSG_DATA;
    aad[1] = seq;
    aad[2] = dir;
    aad[3] = payload[2];
    aad[4] = payload[3];
    iv_for_seq(iv, iv_base, seq);
    rc = pqc_aead_open(key, iv, aad, sizeof(aad),
                       payload + PQC_DATA_HDR_LEN, n,
                       payload + PQC_DATA_HDR_LEN + n,
                       plain);
    pqc_cleanse(iv, sizeof(iv));
    pqc_pipe_consume(rx);
    if (rc != PQC_OK) {
        return rc;
    }
    *seq_in = seq;
    *plain_len = n;
    return PQC_OK;
}

int pqc_point_a_send_data(pqc_point_a *point, pqc_pipe *tx, pqc_work *work,
                          const uint8_t *plain, size_t plain_len)
{
    if (point == NULL) {
        return PQC_ERR_ARG;
    }
    if (point->state != PQC_A_ESTABLISHED) {
        return PQC_ERR_STATE;
    }
    return seal_and_send(&point->seq_out, point->keys_ready,
                         point->key_a2b, point->iv_a2b, PQC_DIR_A2B,
                         tx, work, plain, plain_len);
}

int pqc_point_b_send_data(pqc_point_b *point, pqc_pipe *tx, pqc_work *work,
                          const uint8_t *plain, size_t plain_len)
{
    if (point == NULL) {
        return PQC_ERR_ARG;
    }
    if (point->state != PQC_B_ESTABLISHED) {
        return PQC_ERR_STATE;
    }
    return seal_and_send(&point->seq_out, point->keys_ready,
                         point->key_b2a, point->iv_b2a, PQC_DIR_B2A,
                         tx, work, plain, plain_len);
}

int pqc_point_a_recv_data(pqc_point_a *point, pqc_pipe *rx,
                          uint8_t *plain, size_t plain_cap, size_t *plain_len)
{
    if (point == NULL) {
        return PQC_ERR_ARG;
    }
    if (point->state != PQC_A_ESTABLISHED) {
        return PQC_ERR_STATE;
    }
    return open_frame(&point->seq_in, point->keys_ready,
                      point->key_b2a, point->iv_b2a, PQC_DIR_B2A,
                      rx, plain, plain_cap, plain_len);
}

int pqc_point_b_recv_data(pqc_point_b *point, pqc_pipe *rx,
                          uint8_t *plain, size_t plain_cap, size_t *plain_len)
{
    if (point == NULL) {
        return PQC_ERR_ARG;
    }
    if (point->state != PQC_B_ESTABLISHED) {
        return PQC_ERR_STATE;
    }
    return open_frame(&point->seq_in, point->keys_ready,
                      point->key_a2b, point->iv_a2b, PQC_DIR_A2B,
                      rx, plain, plain_cap, plain_len);
}
