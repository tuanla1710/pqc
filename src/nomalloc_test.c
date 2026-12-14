#include "pqc_endpoint.h"
#include "sym.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern int pqc_forbid_heap;

static int handshake(void)
{
    static pqc_point_a point_a;
    static pqc_point_b point_b;
    static pqc_channel channel;
    static pqc_work work;
    pqc_identity *identity = NULL;
    uint8_t pub[PQC_DSA_PUB_LEN];
    size_t pub_len = sizeof(pub);
    uint8_t got[32];
    size_t got_len = 0;
    const uint8_t msg[] = "temp=23.5C";
    const uint8_t ack[] = "ack";
    int rc;

    rc = pqc_sym_selftest();
    if (rc != PQC_OK) {
        return rc;
    }
    rc = pqc_identity_generate(&identity);
    if (rc != PQC_OK) {
        return rc;
    }
    rc = pqc_identity_export_pub(identity, pub, &pub_len);
    if (rc != PQC_OK) {
        pqc_identity_free(identity);
        return rc;
    }

    memset(&point_b, 0, sizeof(point_b));
    pqc_channel_init(&channel);
    rc = pqc_point_b_init(&point_b, identity);
    if (rc != PQC_OK) {
        pqc_identity_free(identity);
        return rc;
    }
    rc = pqc_point_a_init(&point_a, pub, pub_len);
    if (rc != PQC_OK) {
        pqc_point_b_reset(&point_b);
        pqc_identity_free(identity);
        return rc;
    }

    rc = pqc_point_a_send_hello(&point_a, &channel.a_to_b);
    if (rc == PQC_OK) {
        rc = pqc_point_b_on_hello(&point_b, &channel.a_to_b, &channel.b_to_a, &work);
    }
    if (rc == PQC_OK) {
        rc = pqc_point_a_on_offer(&point_a, &channel.b_to_a, &channel.a_to_b, &work);
    }
    if (rc == PQC_OK) {
        rc = pqc_point_b_on_accept(&point_b, &channel.a_to_b, &work);
    }
    if (rc == PQC_OK) {
        rc = pqc_point_a_send_data(&point_a, &channel.a_to_b, &work, msg, sizeof(msg) - 1u);
    }
    if (rc == PQC_OK) {
        rc = pqc_point_b_recv_data(&point_b, &channel.a_to_b, got, sizeof(got), &got_len);
    }
    if (rc == PQC_OK &&
        (got_len != sizeof(msg) - 1u || memcmp(got, msg, got_len) != 0)) {
        rc = PQC_ERR_CRYPTO;
    }
    if (rc == PQC_OK) {
        rc = pqc_point_b_send_data(&point_b, &channel.b_to_a, &work, ack, sizeof(ack) - 1u);
    }
    got_len = 0;
    if (rc == PQC_OK) {
        rc = pqc_point_a_recv_data(&point_a, &channel.b_to_a, got, sizeof(got), &got_len);
    }
    if (rc == PQC_OK &&
        (got_len != sizeof(ack) - 1u || memcmp(got, ack, got_len) != 0)) {
        rc = PQC_ERR_CRYPTO;
    }

    pqc_point_a_reset(&point_a);
    pqc_point_b_reset(&point_b);
    pqc_identity_free(identity);
    pqc_cleanse(pub, sizeof(pub));
    pqc_cleanse(got, sizeof(got));
    pqc_cleanse(&work, sizeof(work));
    return rc;
}

int main(void)
{
    int rc;

    pqc_forbid_heap = 1;
    rc = handshake();
    pqc_forbid_heap = 0;
    if (rc != PQC_OK) {
        fprintf(stderr, "nomalloc handshake failed (%d)\n", rc);
        if (pqc_sym_fail_reason != NULL) {
            fprintf(stderr, "sym: %s\n", pqc_sym_fail_reason);
        }
        return EXIT_FAILURE;
    }
    printf("handshake without malloc: ok\n");
    return EXIT_SUCCESS;
}
