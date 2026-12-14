#include "pqc.h"

#include <stdio.h>
#include <string.h>

/*
 * Smallest program that links only liblightpqc.a.
 * A radio stack replaces the two pipes with a driver that has already
 * reassembled one frame of at most PQC_OFFER_FRAME_LEN bytes.
 */

int main(void)
{
    pqc_identity *id = NULL;
    uint8_t pub[PQC_DSA_PUB_LEN];
    size_t pub_len = sizeof(pub);
    pqc_point_a a;
    pqc_point_b b;
    pqc_channel ch;
    pqc_work work;
    uint8_t got[32];
    size_t got_len = 0;
    const uint8_t reading[] = "temp=23.5C";
    const uint8_t ack[] = "ack";
    int rc;

    memset(&b, 0, sizeof(b));
    rc = pqc_identity_generate(&id);
    if (rc != PQC_OK) {
        return rc;
    }
    rc = pqc_identity_export_pub(id, pub, &pub_len);
    if (rc != PQC_OK) {
        pqc_identity_free(id);
        return rc;
    }
    rc = pqc_point_b_init(&b, id);
    if (rc != PQC_OK) {
        pqc_identity_free(id);
        return rc;
    }

    pqc_channel_init(&ch);
    rc = pqc_point_a_init(&a, pub, pub_len);
    if (rc != PQC_OK) {
        pqc_point_b_reset(&b);
        pqc_identity_free(id);
        return rc;
    }

    rc = pqc_point_a_send_hello(&a, &ch.a_to_b);
    if (rc == PQC_OK) {
        rc = pqc_point_b_on_hello(&b, &ch.a_to_b, &ch.b_to_a, &work);
    }
    if (rc == PQC_OK) {
        rc = pqc_point_a_on_offer(&a, &ch.b_to_a, &ch.a_to_b, &work);
    }
    if (rc == PQC_OK) {
        rc = pqc_point_b_on_accept(&b, &ch.a_to_b, &work);
    }
    if (rc == PQC_OK) {
        rc = pqc_point_a_send_data(&a, &ch.a_to_b, &work, reading, sizeof(reading) - 1u);
    }
    if (rc == PQC_OK) {
        rc = pqc_point_b_recv_data(&b, &ch.a_to_b, got, sizeof(got), &got_len);
    }
    if (rc != PQC_OK || got_len != sizeof(reading) - 1u ||
        memcmp(got, reading, got_len) != 0) {
        pqc_point_a_reset(&a);
        pqc_point_b_reset(&b);
        pqc_identity_free(id);
        return rc == PQC_OK ? 1 : rc;
    }

    rc = pqc_point_b_send_data(&b, &ch.b_to_a, &work, ack, sizeof(ack) - 1u);
    got_len = 0;
    if (rc == PQC_OK) {
        rc = pqc_point_a_recv_data(&a, &ch.b_to_a, got, sizeof(got), &got_len);
    }
    if (rc != PQC_OK || got_len != sizeof(ack) - 1u || memcmp(got, ack, got_len) != 0) {
        pqc_point_a_reset(&a);
        pqc_point_b_reset(&b);
        pqc_identity_free(id);
        return rc == PQC_OK ? 1 : rc;
    }

    pqc_point_a_reset(&a);
    pqc_point_b_reset(&b);
    pqc_identity_free(id);
    pqc_cleanse(pub, sizeof(pub));
    pqc_cleanse(got, sizeof(got));
    printf("two peers: ok\n");
    return 0;
}
