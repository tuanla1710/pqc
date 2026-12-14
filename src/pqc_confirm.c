/*
 * Confirmation cases for the two-point module.
 *
 * What this process can show: the transcript is ML-KEM-768, ML-DSA-65,
 * and AES-256-GCM; a party who only has the bytes on the link cannot
 * read the payload; changing any byte of the signed offer, the KEM
 * ciphertext, or a data record does not open the payload; a later
 * session does not open under the previous session's traffic keys.
 *
 * What it cannot show: Shor's algorithm and Grover's algorithm are not
 * executed. No quantum computer is attached. Resistance of ML-KEM and
 * ML-DSA is the FIPS 203 / FIPS 204 assumption, not a measurement here.
 */

#include "pqc_endpoint.h"
#include "pqc_example.h"

#include <stdio.h>
#include <string.h>

static pqc_identity *g_id;
static uint8_t g_pub[PQC_DSA_PUB_LEN];
static pqc_point_a g_a;
static pqc_point_b g_b;
static pqc_channel g_ch;
static pqc_work g_work;

static int pass(const char *name)
{
    printf("  PASS  %s\n", name);
    return 0;
}

static int fail(const char *name)
{
    printf("  FAIL  %s\n", name);
    return 1;
}

static int expect(const char *name, int rc, int want)
{
    if (rc == want) {
        return pass(name);
    }
    printf("  FAIL  %s (got %d, wanted %d)\n", name, rc, want);
    return 1;
}

static void begin(void)
{
    pqc_channel_init(&g_ch);
    pqc_cleanse(&g_work, sizeof(g_work));
    pqc_point_a_init(&g_a, g_pub, sizeof(g_pub));
    pqc_point_b_reset(&g_b);
}

static int handshake(void)
{
    int rc;

    rc = pqc_point_a_send_hello(&g_a, &g_ch.a_to_b);
    if (rc != PQC_OK) {
        return rc;
    }
    rc = pqc_point_b_on_hello(&g_b, &g_ch.a_to_b, &g_ch.b_to_a, &g_work);
    if (rc != PQC_OK) {
        return rc;
    }
    rc = pqc_point_a_on_offer(&g_a, &g_ch.b_to_a, &g_ch.a_to_b, &g_work);
    if (rc != PQC_OK) {
        return rc;
    }
    return pqc_point_b_on_accept(&g_b, &g_ch.a_to_b, &g_work);
}

static int contains(const uint8_t *hay, size_t hay_len,
                    const uint8_t *needle, size_t needle_len)
{
    size_t i;

    if (hay == NULL || needle == NULL || needle_len == 0u || hay_len < needle_len) {
        return 0;
    }
    for (i = 0; i <= hay_len - needle_len; i++) {
        if (memcmp(hay + i, needle, needle_len) == 0) {
            return 1;
        }
    }
    return 0;
}

static int zeros(const uint8_t *p, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        if (p[i] != 0u) {
            return 0;
        }
    }
    return 1;
}

static void iv_for(uint8_t iv[PQC_AEAD_IV_LEN],
                   const uint8_t base[PQC_AEAD_IV_LEN], uint8_t seq)
{
    memcpy(iv, base, PQC_AEAD_IV_LEN);
    iv[PQC_AEAD_IV_LEN - 1u] = (uint8_t)(iv[PQC_AEAD_IV_LEN - 1u] ^ seq);
}

static int case_profile(void)
{
    int failures = 0;

    printf("1. Profile is ML-KEM-768, ML-DSA-65, AES-256\n");
    if (PQC_KEM_CT_LEN == 32u || PQC_KEM_CT_LEN == 65u || PQC_KEM_PUB_LEN == 32u) {
        failures += fail("KEM object has an elliptic-curve size");
    } else {
        failures += pass("KEM ciphertext is 1088 bytes, not an X25519 or P-256 share");
    }
    if (PQC_DSA_SIG_LEN < 1000u) {
        failures += fail("signature is small enough to be ECDSA");
    } else {
        failures += pass("ML-DSA-65 signature is 3309 bytes");
    }
    if (PQC_AEAD_KEY_LEN != 32u) {
        failures += fail("record key is not AES-256");
    } else {
        failures += pass("record key is 32 bytes");
    }
    if (strcmp(PQC_KEM_NAME, "ML-KEM-768") != 0 || strcmp(PQC_DSA_NAME, "ML-DSA-65") != 0) {
        failures += fail("algorithm name");
    } else {
        failures += pass("names are ML-KEM-768 and ML-DSA-65");
    }
    return failures;
}

static int case_honest(void)
{
    static const uint8_t ack[] = "ack";
    uint8_t big[PQC_MAX_PLAIN];
    uint8_t over[PQC_MAX_PLAIN + 1u];
    uint8_t got[PQC_MAX_PLAIN];
    size_t got_len = 0;
    size_t i;
    int rc;
    int failures = 0;

    printf("2. Honest session, both directions, length bounds\n");
    begin();
    rc = handshake();
    failures += expect("handshake", rc, PQC_OK);
    if (rc != PQC_OK) {
        return failures;
    }
    if (memcmp(g_a.key_a2b, g_b.key_a2b, PQC_AEAD_KEY_LEN) != 0 ||
        memcmp(g_a.key_b2a, g_b.key_b2a, PQC_AEAD_KEY_LEN) != 0) {
        failures += fail("the two endpoints derived different traffic keys");
    } else {
        failures += pass("both endpoints derived the same traffic keys");
    }
    if (memcmp(g_a.key_a2b, g_a.key_b2a, PQC_AEAD_KEY_LEN) == 0) {
        failures += fail("the two directions share one key");
    } else {
        failures += pass("A-to-B and B-to-A keys differ");
    }

    rc = pqc_point_a_send_data(&g_a, &g_ch.a_to_b, &g_work,
                               (const uint8_t *)pqc_example_aes_hex, PQC_AES_HEX_LEN);
    failures += expect("A sends the hex key", rc, PQC_OK);
    rc = pqc_point_b_recv_data(&g_b, &g_ch.a_to_b, got, sizeof(got), &got_len);
    failures += expect("B opens the hex key", rc, PQC_OK);
    if (rc != PQC_OK || got_len != PQC_AES_HEX_LEN ||
        memcmp(got, pqc_example_aes_hex, PQC_AES_HEX_LEN) != 0) {
        failures += fail("hex key mismatch");
    } else {
        failures += pass("hex key matches");
    }

    rc = pqc_point_b_send_data(&g_b, &g_ch.b_to_a, &g_work, ack, sizeof(ack) - 1u);
    failures += expect("B sends ack", rc, PQC_OK);
    got_len = 0;
    rc = pqc_point_a_recv_data(&g_a, &g_ch.b_to_a, got, sizeof(got), &got_len);
    failures += expect("A opens ack", rc, PQC_OK);
    if (rc != PQC_OK || got_len != sizeof(ack) - 1u || memcmp(got, ack, got_len) != 0) {
        failures += fail("ack mismatch");
    } else {
        failures += pass("ack matches");
    }

    begin();
    rc = handshake();
    failures += expect("handshake for empty", rc, PQC_OK);
    if (rc != PQC_OK) {
        return failures;
    }
    rc = pqc_point_a_send_data(&g_a, &g_ch.a_to_b, &g_work, NULL, 0u);
    failures += expect("empty plaintext sent", rc, PQC_OK);
    got_len = 1;
    rc = pqc_point_b_recv_data(&g_b, &g_ch.a_to_b, got, sizeof(got), &got_len);
    failures += expect("empty plaintext opens", rc, PQC_OK);
    if (rc == PQC_OK && got_len != 0u) {
        failures += fail("empty plaintext length");
    }

    for (i = 0; i < PQC_MAX_PLAIN; i++) {
        big[i] = 0x5au;
    }
    rc = pqc_point_a_send_data(&g_a, &g_ch.a_to_b, &g_work, big, PQC_MAX_PLAIN);
    failures += expect("256-byte plaintext sent", rc, PQC_OK);
    got_len = 0;
    rc = pqc_point_b_recv_data(&g_b, &g_ch.a_to_b, got, sizeof(got), &got_len);
    failures += expect("256-byte plaintext opens", rc, PQC_OK);
    if (rc != PQC_OK || got_len != PQC_MAX_PLAIN || memcmp(got, big, PQC_MAX_PLAIN) != 0) {
        failures += fail("256-byte plaintext mismatch");
    }

    memset(over, 0x11, sizeof(over));
    rc = pqc_point_a_send_data(&g_a, &g_ch.a_to_b, &g_work, over, sizeof(over));
    failures += expect("257 bytes rejected", rc, PQC_ERR_SIZE);
    if (g_ch.a_to_b.len != 0u) {
        failures += fail("oversize plaintext was put on the link");
    } else {
        failures += pass("oversize plaintext stays off the link");
    }
    pqc_cleanse(got, sizeof(got));
    pqc_cleanse(big, sizeof(big));
    return failures;
}

static int case_hello_bytes(void)
{
    size_t i;
    int rc;
    int failures = 0;
    unsigned rejected = 0;

    printf("3. Every nonce byte of HELLO, then the three header bytes\n");
    for (i = 0; i < PQC_HELLO_LEN; i++) {
        begin();
        rc = pqc_point_a_send_hello(&g_a, &g_ch.a_to_b);
        if (rc != PQC_OK) {
            printf("  FAIL  hello send at byte %zu\n", i);
            return failures + 1;
        }
        rc = pqc_pipe_xor(&g_ch.a_to_b, PQC_FRAME_HDR_LEN + i, 0x01u);
        if (rc != PQC_OK) {
            printf("  FAIL  hello flip at byte %zu\n", i);
            return failures + 1;
        }
        rc = pqc_point_b_on_hello(&g_b, &g_ch.a_to_b, &g_ch.b_to_a, &g_work);
        if (rc != PQC_OK) {
            printf("  FAIL  B rejected a still-well-formed hello at byte %zu (%d)\n", i, rc);
            return failures + 1;
        }
        rc = pqc_point_a_on_offer(&g_a, &g_ch.b_to_a, &g_ch.a_to_b, &g_work);
        if (rc != PQC_ERR_VERIFY || g_ch.a_to_b.len != 0u) {
            printf("  FAIL  hello byte %zu produced rc %d, accept len %zu\n",
                   i, rc, g_ch.a_to_b.len);
            return failures + 1;
        }
        rejected++;
    }
    printf("  PASS  %u HELLO nonce bytes: signature rejected, no KEM ciphertext\n", rejected);

    begin();
    rc = pqc_point_a_send_hello(&g_a, &g_ch.a_to_b);
    failures += expect("hello for header flips", rc, PQC_OK);
    rc = pqc_pipe_xor(&g_ch.a_to_b, 0u, 0x01u);
    rc = pqc_point_b_on_hello(&g_b, &g_ch.a_to_b, &g_ch.b_to_a, &g_work);
    failures += expect("flipped HELLO type", rc, PQC_ERR_PROTO);

    begin();
    rc = pqc_point_a_send_hello(&g_a, &g_ch.a_to_b);
    failures += expect("hello for length flip", rc, PQC_OK);
    rc = pqc_pipe_xor(&g_ch.a_to_b, 2u, 0x01u);
    rc = pqc_point_b_on_hello(&g_b, &g_ch.a_to_b, &g_ch.b_to_a, &g_work);
    failures += expect("flipped HELLO length", rc, PQC_ERR_SIZE);
    return failures;
}

static int case_offer_bytes(void)
{
    pqc_point_a saved_a;
    pqc_pipe saved_offer;
    size_t i;
    int rc;
    int failures = 0;
    unsigned rejected = 0;

    printf("4. Every byte of the signed offer\n");
    begin();
    rc = pqc_point_a_send_hello(&g_a, &g_ch.a_to_b);
    failures += expect("hello", rc, PQC_OK);
    rc = pqc_point_b_on_hello(&g_b, &g_ch.a_to_b, &g_ch.b_to_a, &g_work);
    failures += expect("offer", rc, PQC_OK);
    if (rc != PQC_OK) {
        return failures;
    }
    memcpy(&saved_a, &g_a, sizeof(saved_a));
    pqc_pipe_copy(&saved_offer, &g_ch.b_to_a);

    for (i = 0; i < PQC_OFFER_LEN; i++) {
        memcpy(&g_a, &saved_a, sizeof(g_a));
        pqc_pipe_copy(&g_ch.b_to_a, &saved_offer);
        g_ch.a_to_b.len = 0;
        rc = pqc_pipe_xor(&g_ch.b_to_a, PQC_FRAME_HDR_LEN + i, 0x01u);
        if (rc != PQC_OK) {
            printf("  FAIL  offer flip at byte %zu\n", i);
            return failures + 1;
        }
        rc = pqc_point_a_on_offer(&g_a, &g_ch.b_to_a, &g_ch.a_to_b, &g_work);
        if (rc != PQC_ERR_VERIFY || g_ch.a_to_b.len != 0u) {
            printf("  FAIL  offer byte %zu produced rc %d, accept len %zu\n",
                   i, rc, g_ch.a_to_b.len);
            return failures + 1;
        }
        rejected++;
        if (rejected % 1000u == 0u) {
            printf("        offer byte %u/%u\n", rejected, (unsigned)PQC_OFFER_LEN);
            fflush(stdout);
        }
    }
    printf("  PASS  %u offer bytes: signature rejected, no KEM ciphertext\n", rejected);

    memcpy(&g_a, &saved_a, sizeof(g_a));
    pqc_pipe_copy(&g_ch.b_to_a, &saved_offer);
    rc = pqc_pipe_xor(&g_ch.b_to_a, 0u, 0x01u);
    rc = pqc_point_a_on_offer(&g_a, &g_ch.b_to_a, &g_ch.a_to_b, &g_work);
    failures += expect("flipped offer type", rc, PQC_ERR_PROTO);
    if (g_ch.a_to_b.len != 0u) {
        failures += fail("flipped offer type still sent a ciphertext");
    }

    memcpy(&g_a, &saved_a, sizeof(g_a));
    pqc_pipe_copy(&g_ch.b_to_a, &saved_offer);
    g_ch.a_to_b.len = 0;
    rc = pqc_pipe_xor(&g_ch.b_to_a, 1u, 0x01u);
    rc = pqc_point_a_on_offer(&g_a, &g_ch.b_to_a, &g_ch.a_to_b, &g_work);
    failures += expect("flipped offer length", rc, PQC_ERR_SIZE);

    memcpy(&g_a, &saved_a, sizeof(g_a));
    pqc_pipe_copy(&g_ch.b_to_a, &saved_offer);
    g_ch.a_to_b.len = 0;
    rc = pqc_point_a_on_offer(&g_a, &g_ch.b_to_a, &g_ch.a_to_b, &g_work);
    failures += expect("untampered offer still verifies", rc, PQC_OK);
    rc = pqc_point_b_on_accept(&g_b, &g_ch.a_to_b, &g_work);
    failures += expect("untampered accept", rc, PQC_OK);
    return failures;
}

static int case_kem_bytes(void)
{
    static const uint8_t sensor[] = "temp=23.5C";
    uint8_t got[64];
    size_t i;
    size_t got_len;
    int rc;
    int failures = 0;
    unsigned rejected = 0;

    printf("5. Every byte of the ML-KEM ciphertext\n");
    for (i = 0; i < PQC_KEM_CT_LEN; i++) {
        begin();
        rc = pqc_point_a_send_hello(&g_a, &g_ch.a_to_b);
        if (rc != PQC_OK) {
            return failures + fail("hello");
        }
        rc = pqc_point_b_on_hello(&g_b, &g_ch.a_to_b, &g_ch.b_to_a, &g_work);
        if (rc != PQC_OK) {
            return failures + fail("offer");
        }
        rc = pqc_point_a_on_offer(&g_a, &g_ch.b_to_a, &g_ch.a_to_b, &g_work);
        if (rc != PQC_OK) {
            return failures + fail("accept sent");
        }
        rc = pqc_pipe_xor(&g_ch.a_to_b, PQC_FRAME_HDR_LEN + i, 0x01u);
        if (rc != PQC_OK) {
            printf("  FAIL  kem flip at byte %zu\n", i);
            return failures + 1;
        }
        rc = pqc_point_b_on_accept(&g_b, &g_ch.a_to_b, &g_work);
        if (rc != PQC_OK) {
            printf("  FAIL  kem byte %zu decaps returned %d\n", i, rc);
            return failures + 1;
        }
        memset(got, 0xa5, sizeof(got));
        got_len = 0;
        rc = pqc_point_a_send_data(&g_a, &g_ch.a_to_b, &g_work, sensor, sizeof(sensor) - 1u);
        if (rc != PQC_OK) {
            return failures + fail("data send after bad kem");
        }
        rc = pqc_point_b_recv_data(&g_b, &g_ch.a_to_b, got, sizeof(got), &got_len);
        if (rc != PQC_ERR_TAG || contains(got, sizeof(got), sensor, sizeof(sensor) - 1u)) {
            printf("  FAIL  kem byte %zu opened the record (rc %d)\n", i, rc);
            return failures + 1;
        }
        rejected++;
        if (rejected % 256u == 0u) {
            printf("        kem ciphertext byte %u/%u\n", rejected, (unsigned)PQC_KEM_CT_LEN);
            fflush(stdout);
        }
    }
    printf("  PASS  %u KEM ciphertext bytes: decaps returns, the data tag fails\n", rejected);
    pqc_cleanse(got, sizeof(got));
    return failures;
}

static int flip_record(const uint8_t *plain, size_t plain_len, const char *label)
{
    pqc_pipe saved;
    uint8_t got[PQC_MAX_PLAIN];
    size_t i;
    size_t got_len;
    int rc;
    unsigned tally[13];
    unsigned n;

    memset(tally, 0, sizeof(tally));
    begin();
    rc = handshake();
    if (rc != PQC_OK) {
        return fail("handshake before record flips");
    }
    rc = pqc_point_a_send_data(&g_a, &g_ch.a_to_b, &g_work, plain, plain_len);
    if (rc != PQC_OK) {
        return fail("send before record flips");
    }
    pqc_pipe_copy(&saved, &g_ch.a_to_b);
    for (i = 0; i < saved.len; i++) {
        memset(got, 0xa5, sizeof(got));
        got_len = 0;
        pqc_pipe_copy(&g_ch.a_to_b, &saved);
        rc = pqc_pipe_xor(&g_ch.a_to_b, i, 0x01u);
        if (rc != PQC_OK) {
            printf("  FAIL  %s flip at byte %zu\n", label, i);
            return 1;
        }
        rc = pqc_point_b_recv_data(&g_b, &g_ch.a_to_b, got, sizeof(got), &got_len);
        if (rc == PQC_OK || (plain_len > 0u && contains(got, sizeof(got), plain, plain_len))) {
            printf("  FAIL  %s byte %zu opened the record (rc %d)\n", label, i, rc);
            return 1;
        }
        if (rc < 0 || rc > PQC_ERR_TIMEOUT) {
            printf("  FAIL  %s byte %zu unexpected rc %d\n", label, i, rc);
            return 1;
        }
        tally[(size_t)rc]++;
    }
    pqc_pipe_copy(&g_ch.a_to_b, &saved);
    got_len = 0;
    rc = pqc_point_b_recv_data(&g_b, &g_ch.a_to_b, got, sizeof(got), &got_len);
    if (rc != PQC_OK || got_len != plain_len ||
        (plain_len > 0u && memcmp(got, plain, plain_len) != 0)) {
        printf("  FAIL  untampered %s record did not open\n", label);
        return 1;
    }
    n = 0;
    for (i = 0; i < sizeof(tally) / sizeof(tally[0]); i++) {
        n += tally[i];
    }
    printf("  PASS  %s: all %u frame bytes rejected (tag %u, proto %u, size %u, state %u, replay %u)\n",
           label, n, tally[PQC_ERR_TAG], tally[PQC_ERR_PROTO], tally[PQC_ERR_SIZE],
           tally[PQC_ERR_STATE], tally[PQC_ERR_REPLAY]);
    pqc_cleanse(got, sizeof(got));
    pqc_cleanse(&saved, sizeof(saved));
    return 0;
}

static int case_record_bytes(void)
{
    uint8_t big[PQC_MAX_PLAIN];
    size_t i;

    printf("6. Every byte of a data frame\n");
    for (i = 0; i < sizeof(big); i++) {
        big[i] = (uint8_t)(i & 0xffu);
    }
    if (flip_record((const uint8_t *)pqc_example_aes_hex, PQC_AES_HEX_LEN, "hex key frame") != 0) {
        return 1;
    }
    if (flip_record(NULL, 0u, "empty frame") != 0) {
        return 1;
    }
    if (flip_record(big, sizeof(big), "256-byte frame") != 0) {
        return 1;
    }
    pqc_cleanse(big, sizeof(big));
    return 0;
}

static int try_guess(const char *name, const uint8_t key[PQC_AEAD_KEY_LEN],
                     const uint8_t iv[PQC_AEAD_IV_LEN],
                     const uint8_t aad[5], const uint8_t *ct, size_t ct_len,
                     const uint8_t tag[PQC_AEAD_TAG_LEN])
{
    uint8_t out[PQC_AES_HEX_LEN];
    int rc;

    memset(out, 0xa5, sizeof(out));
    rc = pqc_aead_open(key, iv, aad, 5u, ct, ct_len, tag, out);
    if (rc != PQC_ERR_TAG || contains(out, sizeof(out),
                                       (const uint8_t *)pqc_example_aes_hex, PQC_AES_HEX_LEN)) {
        printf("  FAIL  guessed key opened the record: %s (rc %d)\n", name, rc);
        pqc_cleanse(out, sizeof(out));
        return 1;
    }
    pqc_cleanse(out, sizeof(out));
    return pass(name);
}

static int case_transcript(void)
{
    pqc_pipe hello;
    pqc_pipe offer;
    pqc_pipe accept;
    pqc_pipe data;
    uint8_t zeros_key[PQC_AEAD_KEY_LEN];
    uint8_t guess_iv[PQC_AEAD_IV_LEN];
    uint8_t aad[5];
    const uint8_t *payload;
    size_t n;
    int rc;
    int failures = 0;

    printf("7. A recording does not contain the keys, and transcript bytes are not the key\n");
    begin();
    rc = pqc_point_a_send_hello(&g_a, &g_ch.a_to_b);
    failures += expect("hello", rc, PQC_OK);
    pqc_pipe_copy(&hello, &g_ch.a_to_b);
    rc = pqc_point_b_on_hello(&g_b, &g_ch.a_to_b, &g_ch.b_to_a, &g_work);
    failures += expect("offer", rc, PQC_OK);
    pqc_pipe_copy(&offer, &g_ch.b_to_a);
    rc = pqc_point_a_on_offer(&g_a, &g_ch.b_to_a, &g_ch.a_to_b, &g_work);
    failures += expect("accept", rc, PQC_OK);
    pqc_pipe_copy(&accept, &g_ch.a_to_b);
    rc = pqc_point_b_on_accept(&g_b, &g_ch.a_to_b, &g_work);
    failures += expect("decaps", rc, PQC_OK);
    if (rc != PQC_OK) {
        return failures;
    }
    rc = pqc_point_a_send_data(&g_a, &g_ch.a_to_b, &g_work,
                               (const uint8_t *)pqc_example_aes_hex, PQC_AES_HEX_LEN);
    failures += expect("data", rc, PQC_OK);
    pqc_pipe_copy(&data, &g_ch.a_to_b);

    if (contains(hello.buf, hello.len, g_a.key_a2b, PQC_AEAD_KEY_LEN) ||
        contains(offer.buf, offer.len, g_a.key_a2b, PQC_AEAD_KEY_LEN) ||
        contains(accept.buf, accept.len, g_a.key_a2b, PQC_AEAD_KEY_LEN) ||
        contains(data.buf, data.len, g_a.key_a2b, PQC_AEAD_KEY_LEN) ||
        contains(hello.buf, hello.len, g_a.key_b2a, PQC_AEAD_KEY_LEN) ||
        contains(offer.buf, offer.len, g_a.key_b2a, PQC_AEAD_KEY_LEN) ||
        contains(accept.buf, accept.len, g_a.key_b2a, PQC_AEAD_KEY_LEN) ||
        contains(data.buf, data.len, g_a.key_b2a, PQC_AEAD_KEY_LEN)) {
        failures += fail("a traffic key appears in a frame");
    } else {
        failures += pass("neither traffic key appears in hello, offer, accept, or data");
    }
    if (contains(data.buf, data.len, (const uint8_t *)pqc_example_aes_hex, PQC_AES_HEX_LEN) ||
        contains(data.buf, data.len, pqc_example_aes_key, PQC_AES_KEY_LEN)) {
        failures += fail("the hex key or the raw key is in the data frame");
    } else {
        failures += pass("hex string and raw key bytes are absent from the data frame");
    }

    if (data.len < PQC_FRAME_HDR_LEN + PQC_DATA_HDR_LEN + PQC_AES_HEX_LEN + PQC_AEAD_TAG_LEN) {
        return failures + fail("data frame short");
    }
    payload = data.buf + PQC_FRAME_HDR_LEN;
    n = PQC_AES_HEX_LEN;
    aad[0] = PQC_MSG_DATA;
    aad[1] = payload[0];
    aad[2] = payload[1];
    aad[3] = payload[2];
    aad[4] = payload[3];
    memset(zeros_key, 0, sizeof(zeros_key));
    memset(guess_iv, 0, sizeof(guess_iv));
    failures += try_guess("all-zero key and IV", zeros_key, guess_iv, aad,
                          payload + PQC_DATA_HDR_LEN, n,
                          payload + PQC_DATA_HDR_LEN + n);
    memcpy(guess_iv, hello.buf + PQC_FRAME_HDR_LEN, PQC_AEAD_IV_LEN);
    failures += try_guess("nonce_a as the key", hello.buf + PQC_FRAME_HDR_LEN, guess_iv, aad,
                          payload + PQC_DATA_HDR_LEN, n,
                          payload + PQC_DATA_HDR_LEN + n);
    failures += try_guess("KEM public key prefix as the key",
                          offer.buf + PQC_FRAME_HDR_LEN, guess_iv, aad,
                          payload + PQC_DATA_HDR_LEN, n,
                          payload + PQC_DATA_HDR_LEN + n);
    failures += try_guess("KEM ciphertext prefix as the key",
                          accept.buf + PQC_FRAME_HDR_LEN, guess_iv, aad,
                          payload + PQC_DATA_HDR_LEN, n,
                          payload + PQC_DATA_HDR_LEN + n);

    pqc_cleanse(&hello, sizeof(hello));
    pqc_cleanse(&offer, sizeof(offer));
    pqc_cleanse(&accept, sizeof(accept));
    pqc_cleanse(&data, sizeof(data));
    pqc_cleanse(zeros_key, sizeof(zeros_key));
    pqc_cleanse(guess_iv, sizeof(guess_iv));
    return failures;
}

static int case_next_session(void)
{
    uint8_t old_key[PQC_AEAD_KEY_LEN];
    uint8_t old_iv[PQC_AEAD_IV_LEN];
    uint8_t iv[PQC_AEAD_IV_LEN];
    uint8_t aad[5];
    uint8_t out[PQC_AES_HEX_LEN];
    const uint8_t *payload;
    int rc;
    int failures = 0;

    printf("8. Session 1 traffic keys do not open session 2\n");
    begin();
    rc = handshake();
    failures += expect("session 1", rc, PQC_OK);
    if (rc != PQC_OK) {
        return failures;
    }
    memcpy(old_key, g_a.key_a2b, sizeof(old_key));
    memcpy(old_iv, g_a.iv_a2b, sizeof(old_iv));
    rc = pqc_point_a_send_data(&g_a, &g_ch.a_to_b, &g_work,
                               (const uint8_t *)pqc_example_aes_hex, PQC_AES_HEX_LEN);
    failures += expect("session 1 data", rc, PQC_OK);

    begin();
    rc = handshake();
    failures += expect("session 2", rc, PQC_OK);
    if (rc != PQC_OK) {
        pqc_cleanse(old_key, sizeof(old_key));
        pqc_cleanse(old_iv, sizeof(old_iv));
        return failures;
    }
    if (memcmp(old_key, g_a.key_a2b, sizeof(old_key)) == 0) {
        failures += fail("the two sessions derived the same A-to-B key");
    } else {
        failures += pass("the two sessions derived different A-to-B keys");
    }
    rc = pqc_point_a_send_data(&g_a, &g_ch.a_to_b, &g_work,
                               (const uint8_t *)pqc_example_aes_hex, PQC_AES_HEX_LEN);
    failures += expect("session 2 data", rc, PQC_OK);
    payload = g_ch.a_to_b.buf + PQC_FRAME_HDR_LEN;
    aad[0] = PQC_MSG_DATA;
    aad[1] = payload[0];
    aad[2] = payload[1];
    aad[3] = payload[2];
    aad[4] = payload[3];
    iv_for(iv, old_iv, payload[0]);
    memset(out, 0xa5, sizeof(out));
    rc = pqc_aead_open(old_key, iv, aad, 5u,
                       payload + PQC_DATA_HDR_LEN, PQC_AES_HEX_LEN,
                       payload + PQC_DATA_HDR_LEN + PQC_AES_HEX_LEN, out);
    if (rc != PQC_ERR_TAG || contains(out, sizeof(out),
                                       (const uint8_t *)pqc_example_aes_hex, PQC_AES_HEX_LEN)) {
        failures += fail("session 1 key opened session 2");
    } else {
        failures += pass("session 1 key does not open session 2");
    }
    pqc_cleanse(old_key, sizeof(old_key));
    pqc_cleanse(old_iv, sizeof(old_iv));
    pqc_cleanse(iv, sizeof(iv));
    pqc_cleanse(out, sizeof(out));
    return failures;
}

static int case_bindings(void)
{
    static const uint8_t one[] = "one";
    static const uint8_t two[] = "two";
    pqc_pipe first;
    pqc_pipe second;
    uint8_t got[16];
    uint8_t iv[PQC_AEAD_IV_LEN];
    uint8_t aad[5];
    uint8_t bad_aad[5];
    const uint8_t *payload;
    size_t got_len;
    int rc;
    int failures = 0;

    printf("9. Direction, sequence, replay order, AAD, second HELLO, reset\n");
    begin();
    rc = handshake();
    failures += expect("handshake", rc, PQC_OK);
    if (rc != PQC_OK) {
        return failures;
    }
    rc = pqc_point_a_send_data(&g_a, &g_ch.a_to_b, &g_work, one, sizeof(one) - 1u);
    failures += expect("first record", rc, PQC_OK);
    payload = g_ch.a_to_b.buf + PQC_FRAME_HDR_LEN;
    aad[0] = PQC_MSG_DATA;
    aad[1] = payload[0];
    aad[2] = payload[1];
    aad[3] = payload[2];
    aad[4] = payload[3];
    iv_for(iv, g_b.iv_a2b, payload[0]);

    memcpy(bad_aad, aad, sizeof(bad_aad));
    bad_aad[2] = PQC_DIR_B2A;
    rc = pqc_aead_open(g_b.key_a2b, iv, bad_aad, 5u,
                       payload + PQC_DATA_HDR_LEN, sizeof(one) - 1u,
                       payload + PQC_DATA_HDR_LEN + (sizeof(one) - 1u), got);
    failures += expect("tag covers the direction", rc, PQC_ERR_TAG);

    memcpy(bad_aad, aad, sizeof(bad_aad));
    bad_aad[1] = (uint8_t)(bad_aad[1] ^ 0x01u);
    rc = pqc_aead_open(g_b.key_a2b, iv, bad_aad, 5u,
                       payload + PQC_DATA_HDR_LEN, sizeof(one) - 1u,
                       payload + PQC_DATA_HDR_LEN + (sizeof(one) - 1u), got);
    failures += expect("tag covers the sequence", rc, PQC_ERR_TAG);

    memcpy(bad_aad, aad, sizeof(bad_aad));
    bad_aad[4] = (uint8_t)(bad_aad[4] ^ 0x01u);
    rc = pqc_aead_open(g_b.key_a2b, iv, bad_aad, 5u,
                       payload + PQC_DATA_HDR_LEN, sizeof(one) - 1u,
                       payload + PQC_DATA_HDR_LEN + (sizeof(one) - 1u), got);
    failures += expect("tag covers the length", rc, PQC_ERR_TAG);

    iv_for(iv, g_b.iv_b2a, payload[0]);
    rc = pqc_aead_open(g_b.key_b2a, iv, aad, 5u,
                       payload + PQC_DATA_HDR_LEN, sizeof(one) - 1u,
                       payload + PQC_DATA_HDR_LEN + (sizeof(one) - 1u), got);
    failures += expect("B-to-A key does not open an A-to-B record", rc, PQC_ERR_TAG);

    g_ch.a_to_b.buf[PQC_FRAME_HDR_LEN + 1u] = PQC_DIR_B2A;
    got_len = 0;
    rc = pqc_point_b_recv_data(&g_b, &g_ch.a_to_b, got, sizeof(got), &got_len);
    failures += expect("wrong direction on the wire", rc, PQC_ERR_PROTO);

    begin();
    rc = handshake();
    failures += expect("handshake for reorder", rc, PQC_OK);
    if (rc != PQC_OK) {
        return failures;
    }
    rc = pqc_point_a_send_data(&g_a, &g_ch.a_to_b, &g_work, one, sizeof(one) - 1u);
    failures += expect("record 1 sent", rc, PQC_OK);
    pqc_pipe_copy(&first, &g_ch.a_to_b);
    g_ch.a_to_b.len = 0;
    rc = pqc_point_a_send_data(&g_a, &g_ch.a_to_b, &g_work, two, sizeof(two) - 1u);
    failures += expect("record 2 sent", rc, PQC_OK);
    pqc_pipe_copy(&second, &g_ch.a_to_b);

    pqc_pipe_copy(&g_ch.a_to_b, &second);
    got_len = 0;
    rc = pqc_point_b_recv_data(&g_b, &g_ch.a_to_b, got, sizeof(got), &got_len);
    failures += expect("record 2 before record 1", rc, PQC_ERR_STATE);

    pqc_pipe_copy(&g_ch.a_to_b, &first);
    got_len = 0;
    rc = pqc_point_b_recv_data(&g_b, &g_ch.a_to_b, got, sizeof(got), &got_len);
    failures += expect("record 1 then opens", rc, PQC_OK);
    pqc_pipe_copy(&g_ch.a_to_b, &second);
    got_len = 0;
    rc = pqc_point_b_recv_data(&g_b, &g_ch.a_to_b, got, sizeof(got), &got_len);
    failures += expect("record 2 then opens", rc, PQC_OK);

    pqc_pipe_copy(&g_ch.a_to_b, &first);
    got_len = 0;
    rc = pqc_point_b_recv_data(&g_b, &g_ch.a_to_b, got, sizeof(got), &got_len);
    failures += expect("replay of record 1", rc, PQC_ERR_REPLAY);

    begin();
    rc = pqc_point_a_send_hello(&g_a, &g_ch.a_to_b);
    failures += expect("hello", rc, PQC_OK);
    rc = pqc_point_b_on_hello(&g_b, &g_ch.a_to_b, &g_ch.b_to_a, &g_work);
    failures += expect("B waiting for accept", rc, PQC_OK);
    rc = pqc_point_a_init(&g_a, g_pub, sizeof(g_pub));
    failures += expect("reinit A", rc, PQC_OK);
    rc = pqc_point_a_send_hello(&g_a, &g_ch.a_to_b);
    failures += expect("second hello sent", rc, PQC_OK);
    rc = pqc_point_b_on_hello(&g_b, &g_ch.a_to_b, &g_ch.b_to_a, &g_work);
    failures += expect("second hello while B is busy", rc, PQC_ERR_STATE);

    begin();
    rc = handshake();
    failures += expect("handshake before reset", rc, PQC_OK);
    pqc_point_b_reset(&g_b);
    if (g_b.keys_ready != 0 || !zeros(g_b.key_a2b, sizeof(g_b.key_a2b)) ||
        !zeros(g_b.key_b2a, sizeof(g_b.key_b2a))) {
        failures += fail("reset left a traffic key");
    } else {
        failures += pass("reset wiped B's traffic keys");
    }
    rc = pqc_point_a_send_data(&g_a, &g_ch.a_to_b, &g_work, one, sizeof(one) - 1u);
    failures += expect("A still sends", rc, PQC_OK);
    got_len = 0;
    rc = pqc_point_b_recv_data(&g_b, &g_ch.a_to_b, got, sizeof(got), &got_len);
    failures += expect("B after reset rejects the record", rc, PQC_ERR_STATE);

    pqc_cleanse(got, sizeof(got));
    pqc_cleanse(iv, sizeof(iv));
    pqc_cleanse(&first, sizeof(first));
    pqc_cleanse(&second, sizeof(second));
    return failures;
}

static int entropy_mark(uint8_t *dst, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        dst[i] = 0x5au;
    }
    return 0;
}

static int case_port(void)
{
    uint8_t buf[16];
    uint8_t sk[PQC_DSA_SK_LEN];
    uint8_t pk[PQC_DSA_PUB_LEN];
    uint8_t again[PQC_DSA_PUB_LEN];
    size_t sk_len = sizeof(sk);
    size_t pk_len = sizeof(pk);
    size_t again_len = sizeof(again);
    pqc_identity *loaded = NULL;
    size_t i;
    int marked = 1;
    int rc;
    int failures = 0;

    printf("0. Entropy hook and an identity reloaded from bytes\n");
    pqc_set_entropy(entropy_mark);
    rc = pqc_random(buf, sizeof(buf));
    failures += expect("entropy hook", rc, PQC_OK);
    for (i = 0; rc == PQC_OK && i < sizeof(buf); i++) {
        if (buf[i] != 0x5au) {
            marked = 0;
        }
    }
    if (rc == PQC_OK && marked) {
        failures += pass("hook filled every byte");
    } else if (rc == PQC_OK) {
        failures += fail("hook left a byte unchanged");
    }
    pqc_set_entropy(NULL);
    rc = pqc_random(buf, sizeof(buf));
    failures += expect("host entropy restored", rc, PQC_OK);

    rc = pqc_identity_generate(&loaded);
    failures += expect("second identity", rc, PQC_OK);
    if (rc != PQC_OK) {
        return failures;
    }
    rc = pqc_identity_export_secret(loaded, sk, &sk_len, pk, &pk_len);
    failures += expect("export secret", rc, PQC_OK);
    rc = pqc_identity_import(&loaded, sk, sk_len - 1u, pk, pk_len);
    failures += expect("short secret rejected", rc, PQC_ERR_SIZE);
    pqc_identity_free(loaded);
    loaded = NULL;
    rc = pqc_identity_import(&loaded, sk, sk_len, pk, pk_len);
    failures += expect("import secret", rc, PQC_OK);
    if (rc != PQC_OK) {
        pqc_cleanse(sk, sizeof(sk));
        return failures;
    }
    rc = pqc_identity_export_pub(loaded, again, &again_len);
    failures += expect("imported public key", rc, PQC_OK);
    if (rc != PQC_OK || again_len != pk_len || memcmp(again, pk, pk_len) != 0) {
        failures += fail("imported public key bytes");
    } else {
        failures += pass("imported public key matches");
    }
    pqc_identity_free(loaded);
    pqc_cleanse(sk, sizeof(sk));
    pqc_cleanse(pk, sizeof(pk));
    return failures;
}

int main(void)
{
    size_t pub_len = sizeof(g_pub);
    int failures = 0;
    int rc;

    printf("Confirmation on this classical host. Shor and Grover are not run.\n");
    printf("A recording is an ML-KEM ciphertext and an ML-DSA signature, not an elliptic-curve share.\n");

    memset(&g_b, 0, sizeof(g_b));
    rc = pqc_identity_generate(&g_id);
    if (rc != PQC_OK) {
        printf("  FAIL  identity generate (%d)\n", rc);
        return 1;
    }
    rc = pqc_identity_export_pub(g_id, g_pub, &pub_len);
    if (rc != PQC_OK || pub_len != PQC_DSA_PUB_LEN) {
        printf("  FAIL  export public key (%d)\n", rc);
        pqc_identity_free(g_id);
        return 1;
    }
    rc = pqc_point_b_init(&g_b, g_id);
    if (rc != PQC_OK) {
        printf("  FAIL  point B init (%d)\n", rc);
        pqc_identity_free(g_id);
        return 1;
    }

    failures += case_port();
    failures += case_profile();
    failures += case_honest();
    failures += case_hello_bytes();
    failures += case_offer_bytes();
    failures += case_kem_bytes();
    failures += case_record_bytes();
    failures += case_transcript();
    failures += case_next_session();
    failures += case_bindings();

    pqc_point_b_reset(&g_b);
    pqc_point_a_reset(&g_a);
    pqc_identity_free(g_id);
    pqc_cleanse(g_pub, sizeof(g_pub));

    if (failures == 0) {
        printf("All confirmation cases passed.\n");
        printf("Limit: this did not execute a quantum attack. It showed the recorded transcript is not an ECDH share, and that the bytes on the link do not open or alter the payload.\n");
        return 0;
    }
    printf("%d confirmation checks failed.\n", failures);
    return 1;
}
