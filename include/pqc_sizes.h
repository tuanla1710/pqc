#ifndef PQC_SIZES_H
#define PQC_SIZES_H

/*
 * Profile: NIST category 3 on both asymmetric algorithms, AES-256-GCM
 * on the records. Lengths are the raw FIPS sizes, not DER.
 * ML-KEM-768 is FIPS 203. ML-DSA-65 is FIPS 204.
 *
 * The KEM secret is ephemeral. Persist only the ML-DSA secret.
 */

#include <stddef.h>
#include <stdint.h>

#define PQC_KEM_NAME "ML-KEM-768"
#define PQC_DSA_NAME "ML-DSA-65"

#define PQC_KEM_PUB_LEN 1184u
#define PQC_KEM_CT_LEN 1088u
#define PQC_KEM_SS_LEN 32u
#define PQC_KEM_SK_LEN 2400u

#define PQC_DSA_PUB_LEN 1952u
#define PQC_DSA_SK_LEN 4032u
#define PQC_DSA_SIG_LEN 3309u

#define PQC_NONCE_LEN 32u
#define PQC_AEAD_KEY_LEN 32u
#define PQC_AEAD_IV_LEN 12u
#define PQC_AEAD_TAG_LEN 16u
#define PQC_MAX_PLAIN 256u

#define PQC_OFFER_LABEL "PQC-EMBED-OFFER-v1"
#define PQC_OFFER_LABEL_LEN (sizeof(PQC_OFFER_LABEL) - 1u)

#define PQC_TRANSCRIPT_LEN \
    (PQC_OFFER_LABEL_LEN + (2u * PQC_NONCE_LEN) + PQC_KEM_PUB_LEN)
#define PQC_OFFER_LEN (PQC_KEM_PUB_LEN + PQC_NONCE_LEN + PQC_DSA_SIG_LEN)
#define PQC_HELLO_LEN PQC_NONCE_LEN
#define PQC_ACCEPT_LEN PQC_KEM_CT_LEN
#define PQC_DATA_HDR_LEN 4u
#define PQC_DATA_MAX_LEN (PQC_DATA_HDR_LEN + PQC_MAX_PLAIN + PQC_AEAD_TAG_LEN)

/* Offer bytes and the signed transcript live in this buffer at the same time. */
#define PQC_WORK_LEN (PQC_OFFER_LEN + PQC_TRANSCRIPT_LEN)

#define PQC_FRAME_HDR_LEN 3u
#define PQC_CHANNEL_CAP (PQC_FRAME_HDR_LEN + PQC_OFFER_LEN)
#define PQC_OFFER_FRAME_LEN PQC_CHANNEL_CAP

#define PQC_MSG_HELLO 0x01u
#define PQC_MSG_OFFER 0x02u
#define PQC_MSG_ACCEPT 0x03u
#define PQC_MSG_DATA 0x04u

#define PQC_DIR_A2B 0xA1u
#define PQC_DIR_B2A 0xB1u

_Static_assert(PQC_OFFER_LABEL_LEN == 18u, "offer label length");
_Static_assert(PQC_OFFER_LEN == 4525u, "offer payload size");
_Static_assert(PQC_OFFER_FRAME_LEN == 4528u, "offer frame on the wire");
_Static_assert(PQC_DSA_SK_LEN == 4032u, "identity secret size");
_Static_assert(PQC_KEM_SK_LEN == 2400u, "kem secret size");
_Static_assert(PQC_TRANSCRIPT_LEN == 1266u, "transcript size");
_Static_assert(PQC_KEM_CT_LEN <= PQC_TRANSCRIPT_LEN, "ciphertext fits after verify");
_Static_assert(PQC_DATA_MAX_LEN <= PQC_OFFER_LEN, "data frame fits in the work buffer");
_Static_assert(PQC_MAX_PLAIN <= 65535u, "plaintext length fits in uint16");

#endif
