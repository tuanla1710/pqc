#include "pqc_endpoint.h"
#include "pqc_example.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static pqc_point_a g_point_a;
static pqc_point_b g_point_b;
static pqc_channel g_channel;
static pqc_work g_work;

static const char *status_str(int rc)
{
    switch (rc) {
    case PQC_OK:
        return "ok";
    case PQC_ERR_ARG:
        return "bad argument";
    case PQC_ERR_NOMEM:
        return "out of memory";
    case PQC_ERR_CRYPTO:
        return "crypto failure";
    case PQC_ERR_SIZE:
        return "size rejected";
    case PQC_ERR_VERIFY:
        return "signature rejected";
    case PQC_ERR_TAG:
        return "aead tag rejected";
    case PQC_ERR_STATE:
        return "bad state";
    case PQC_ERR_CHANNEL:
        return "channel empty or full";
    case PQC_ERR_REPLAY:
        return "replay rejected";
    case PQC_ERR_RANDOM:
        return "rng failure";
    case PQC_ERR_PROTO:
        return "protocol rejected";
    case PQC_ERR_TIMEOUT:
        return "timed out";
    default:
        return "unknown";
    }
}

static void begin_session(const uint8_t *peer_pub, size_t peer_len)
{
    pqc_channel_init(&g_channel);
    pqc_cleanse(&g_work, sizeof(g_work));
    pqc_point_a_init(&g_point_a, peer_pub, peer_len);
    pqc_point_b_reset(&g_point_b);
}

static int handshake(void)
{
    int rc;

    rc = pqc_point_a_send_hello(&g_point_a, &g_channel.a_to_b);
    if (rc != PQC_OK) {
        return rc;
    }
    rc = pqc_point_b_on_hello(&g_point_b, &g_channel.a_to_b, &g_channel.b_to_a, &g_work);
    if (rc != PQC_OK) {
        return rc;
    }
    rc = pqc_point_a_on_offer(&g_point_a, &g_channel.b_to_a, &g_channel.a_to_b, &g_work);
    if (rc != PQC_OK) {
        return rc;
    }
    return pqc_point_b_on_accept(&g_point_b, &g_channel.a_to_b, &g_work);
}

static int expect(const char *name, int rc, int want)
{
    if (rc == want) {
        printf("  PASS  %s\n", name);
        return 0;
    }
    printf("  FAIL  %s (got %s, wanted %s)\n", name, status_str(rc), status_str(want));
    return 1;
}

static int scenario_messages(const uint8_t *peer_pub, size_t peer_len)
{
    static const uint8_t sensor[] = "temp=23.5C";
    static const uint8_t ack[] = "ack";
    uint8_t got[64];
    size_t got_len = 0;
    int rc;
    int failures = 0;

    printf("1. Honest session, both directions\n");
    begin_session(peer_pub, peer_len);
    rc = handshake();
    failures += expect("handshake", rc, PQC_OK);
    if (rc != PQC_OK) {
        return failures;
    }

    rc = pqc_point_a_send_data(&g_point_a, &g_channel.a_to_b, &g_work,
                               sensor, sizeof(sensor) - 1u);
    failures += expect("A seals sensor reading", rc, PQC_OK);
    rc = pqc_point_b_recv_data(&g_point_b, &g_channel.a_to_b, got, sizeof(got), &got_len);
    failures += expect("B opens sensor reading", rc, PQC_OK);
    if (rc == PQC_OK &&
        (got_len != sizeof(sensor) - 1u || memcmp(got, sensor, got_len) != 0)) {
        printf("  FAIL  sensor plaintext mismatch\n");
        failures++;
    } else if (rc == PQC_OK) {
        printf("        B received \"%.*s\"\n", (int)got_len, got);
    }

    rc = pqc_point_b_send_data(&g_point_b, &g_channel.b_to_a, &g_work, ack, sizeof(ack) - 1u);
    failures += expect("B seals ack", rc, PQC_OK);
    got_len = 0;
    rc = pqc_point_a_recv_data(&g_point_a, &g_channel.b_to_a, got, sizeof(got), &got_len);
    failures += expect("A opens ack", rc, PQC_OK);
    if (rc == PQC_OK && (got_len != sizeof(ack) - 1u || memcmp(got, ack, got_len) != 0)) {
        printf("  FAIL  ack plaintext mismatch\n");
        failures++;
    } else if (rc == PQC_OK) {
        printf("        A received \"%.*s\"\n", (int)got_len, got);
    }
    pqc_cleanse(got, sizeof(got));
    return failures;
}

static int scenario_bad_signature(const uint8_t *peer_pub, size_t peer_len)
{
    int rc;
    int failures = 0;

    printf("2. One flipped bit in the ML-DSA signature\n");
    begin_session(peer_pub, peer_len);
    rc = pqc_point_a_send_hello(&g_point_a, &g_channel.a_to_b);
    failures += expect("hello", rc, PQC_OK);
    rc = pqc_point_b_on_hello(&g_point_b, &g_channel.a_to_b, &g_channel.b_to_a, &g_work);
    failures += expect("offer sent", rc, PQC_OK);
    rc = pqc_pipe_xor(&g_channel.b_to_a, g_channel.b_to_a.len - 1u, 0x01u);
    failures += expect("flip last signature byte", rc, PQC_OK);
    rc = pqc_point_a_on_offer(&g_point_a, &g_channel.b_to_a, &g_channel.a_to_b, &g_work);
    failures += expect("A rejects the offer", rc, PQC_ERR_VERIFY);
    if (g_channel.a_to_b.len != 0) {
        printf("  FAIL  A sent a KEM ciphertext after a bad signature\n");
        failures++;
    } else {
        printf("  PASS  A sent no KEM ciphertext\n");
    }
    return failures;
}

static int scenario_bad_tag(const uint8_t *peer_pub, size_t peer_len)
{
    static const uint8_t sensor[] = "temp=23.5C";
    uint8_t got[64];
    size_t got_len = 0;
    int rc;
    int failures = 0;

    printf("3. One flipped bit in the AES-GCM ciphertext\n");
    begin_session(peer_pub, peer_len);
    rc = handshake();
    failures += expect("handshake", rc, PQC_OK);
    if (rc != PQC_OK) {
        return failures;
    }
    rc = pqc_point_a_send_data(&g_point_a, &g_channel.a_to_b, &g_work,
                               sensor, sizeof(sensor) - 1u);
    failures += expect("data sent", rc, PQC_OK);
    /* Header is 3 bytes; flip the first ciphertext byte, not the length. */
    rc = pqc_pipe_xor(&g_channel.a_to_b, PQC_FRAME_HDR_LEN + PQC_DATA_HDR_LEN, 0x01u);
    failures += expect("flip ciphertext byte", rc, PQC_OK);
    rc = pqc_point_b_recv_data(&g_point_b, &g_channel.a_to_b, got, sizeof(got), &got_len);
    failures += expect("B rejects the record", rc, PQC_ERR_TAG);
    pqc_cleanse(got, sizeof(got));
    return failures;
}

static int scenario_replay(const uint8_t *peer_pub, size_t peer_len)
{
    static const uint8_t sensor[] = "temp=23.5C";
    pqc_pipe saved;
    uint8_t got[64];
    size_t got_len = 0;
    int rc;
    int failures = 0;

    printf("4. Replay of a valid data frame\n");
    begin_session(peer_pub, peer_len);
    rc = handshake();
    failures += expect("handshake", rc, PQC_OK);
    if (rc != PQC_OK) {
        return failures;
    }
    rc = pqc_point_a_send_data(&g_point_a, &g_channel.a_to_b, &g_work,
                               sensor, sizeof(sensor) - 1u);
    failures += expect("data sent", rc, PQC_OK);
    pqc_pipe_copy(&saved, &g_channel.a_to_b);
    rc = pqc_point_b_recv_data(&g_point_b, &g_channel.a_to_b, got, sizeof(got), &got_len);
    failures += expect("first delivery", rc, PQC_OK);
    pqc_pipe_copy(&g_channel.a_to_b, &saved);
    got_len = 0;
    rc = pqc_point_b_recv_data(&g_point_b, &g_channel.a_to_b, got, sizeof(got), &got_len);
    failures += expect("second delivery", rc, PQC_ERR_REPLAY);
    pqc_cleanse(got, sizeof(got));
    pqc_cleanse(&saved, sizeof(saved));
    return failures;
}

static int scenario_wrong_identity(const uint8_t *real_pub, size_t real_len)
{
    pqc_identity *other = NULL;
    uint8_t other_pub[PQC_DSA_PUB_LEN];
    size_t other_len = sizeof(other_pub);
    int rc;
    int failures = 0;

    printf("5. Point A provisioned with a different identity public key\n");
    (void)real_pub;
    (void)real_len;
    rc = pqc_identity_generate(&other);
    failures += expect("generate a second identity", rc, PQC_OK);
    if (rc != PQC_OK) {
        return failures;
    }
    rc = pqc_identity_export_pub(other, other_pub, &other_len);
    failures += expect("export the second public key", rc, PQC_OK);
    if (rc != PQC_OK) {
        pqc_identity_free(other);
        return failures;
    }

    begin_session(other_pub, other_len);
    rc = pqc_point_a_send_hello(&g_point_a, &g_channel.a_to_b);
    failures += expect("hello", rc, PQC_OK);
    rc = pqc_point_b_on_hello(&g_point_b, &g_channel.a_to_b, &g_channel.b_to_a, &g_work);
    failures += expect("B signs with its own identity", rc, PQC_OK);
    rc = pqc_point_a_on_offer(&g_point_a, &g_channel.b_to_a, &g_channel.a_to_b, &g_work);
    failures += expect("A rejects the offer", rc, PQC_ERR_VERIFY);
    pqc_identity_free(other);
    pqc_cleanse(other_pub, sizeof(other_pub));
    return failures;
}

static int scenario_implicit_reject(const uint8_t *peer_pub, size_t peer_len)
{
    static const uint8_t sensor[] = "temp=23.5C";
    uint8_t got[64];
    size_t got_len = 0;
    int rc;
    int failures = 0;

    printf("6. One flipped bit in the ML-KEM ciphertext\n");
    begin_session(peer_pub, peer_len);
    rc = pqc_point_a_send_hello(&g_point_a, &g_channel.a_to_b);
    failures += expect("hello", rc, PQC_OK);
    rc = pqc_point_b_on_hello(&g_point_b, &g_channel.a_to_b, &g_channel.b_to_a, &g_work);
    failures += expect("offer", rc, PQC_OK);
    rc = pqc_point_a_on_offer(&g_point_a, &g_channel.b_to_a, &g_channel.a_to_b, &g_work);
    failures += expect("accept sent", rc, PQC_OK);
    rc = pqc_pipe_xor(&g_channel.a_to_b, PQC_FRAME_HDR_LEN, 0x01u);
    failures += expect("flip first KEM ciphertext byte", rc, PQC_OK);
    rc = pqc_point_b_on_accept(&g_point_b, &g_channel.a_to_b, &g_work);
    failures += expect("decapsulation returns a key (implicit reject)", rc, PQC_OK);
    if (rc != PQC_OK) {
        return failures;
    }
    rc = pqc_point_a_send_data(&g_point_a, &g_channel.a_to_b, &g_work,
                               sensor, sizeof(sensor) - 1u);
    failures += expect("A sends data under the real key", rc, PQC_OK);
    rc = pqc_point_b_recv_data(&g_point_b, &g_channel.a_to_b, got, sizeof(got), &got_len);
    failures += expect("B cannot open it", rc, PQC_ERR_TAG);
    pqc_cleanse(got, sizeof(got));
    return failures;
}

static int scenario_aes256_hex(const uint8_t *peer_pub, size_t peer_len)
{
    uint8_t decoded[PQC_AES_KEY_LEN];
    uint8_t got_hex[PQC_AES_HEX_LEN];
    uint8_t got_key[PQC_AES_KEY_LEN];
    size_t got_len = 0;
    int rc;
    int failures = 0;

    printf("7. Send an AES-256 key as a 64-digit hex string\n");
    printf("        %s\n", pqc_example_aes_hex);

    rc = pqc_hex_decode((const uint8_t *)pqc_example_aes_hex, PQC_AES_HEX_LEN, decoded, sizeof(decoded));
    failures += expect("example hex decodes", rc, PQC_OK);
    if (rc == PQC_OK && memcmp(decoded, pqc_example_aes_key, PQC_AES_KEY_LEN) != 0) {
        printf("  FAIL  example hex does not match the 32 key bytes\n");
        failures++;
    } else if (rc == PQC_OK) {
        printf("  PASS  example hex matches the 32 key bytes\n");
    }
    rc = pqc_hex_decode((const uint8_t *)"00112233445566778899aabbccddeeff00112233445566778899aabbccddeef",
                    63u, decoded, sizeof(decoded));
    failures += expect("odd-length hex rejected", rc, PQC_ERR_SIZE);
    rc = pqc_hex_decode((const uint8_t *)"gg112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                    PQC_AES_HEX_LEN, decoded, sizeof(decoded));
    failures += expect("non-hex digit rejected", rc, PQC_ERR_PROTO);

    begin_session(peer_pub, peer_len);
    rc = handshake();
    failures += expect("handshake", rc, PQC_OK);
    if (rc != PQC_OK) {
        pqc_cleanse(decoded, sizeof(decoded));
        return failures;
    }

    rc = pqc_point_a_send_data(&g_point_a, &g_channel.a_to_b, &g_work,
                               (const uint8_t *)pqc_example_aes_hex, PQC_AES_HEX_LEN);
    failures += expect("A sends the hex string", rc, PQC_OK);
    rc = pqc_point_b_recv_data(&g_point_b, &g_channel.a_to_b, got_hex, sizeof(got_hex), &got_len);
    failures += expect("B opens the hex string", rc, PQC_OK);
    if (rc != PQC_OK || got_len != PQC_AES_HEX_LEN ||
        memcmp(got_hex, pqc_example_aes_hex, PQC_AES_HEX_LEN) != 0) {
        printf("  FAIL  received hex string mismatch\n");
        failures++;
    } else {
        printf("  PASS  received hex string matches\n");
        printf("        B received %.*s\n", (int)got_len, got_hex);
    }

    rc = pqc_hex_decode(got_hex, got_len, got_key, sizeof(got_key));
    failures += expect("B parses 32 key bytes", rc, PQC_OK);
    if (rc == PQC_OK && memcmp(got_key, pqc_example_aes_key, PQC_AES_KEY_LEN) != 0) {
        printf("  FAIL  recovered AES-256 key mismatch\n");
        failures++;
    } else if (rc == PQC_OK) {
        printf("  PASS  recovered AES-256 key matches\n");
    }

    pqc_cleanse(decoded, sizeof(decoded));
    pqc_cleanse(got_hex, sizeof(got_hex));
    pqc_cleanse(got_key, sizeof(got_key));
    return failures;
}

static int span_contains(const uint8_t *hay, size_t hay_len,
                         const uint8_t *needle, size_t needle_len)
{
    size_t i;

    if (hay == NULL || needle == NULL || needle_len == 0 || hay_len < needle_len) {
        return 0;
    }
    for (i = 0; i <= hay_len - needle_len; i++) {
        if (memcmp(hay + i, needle, needle_len) == 0) {
            return 1;
        }
    }
    return 0;
}

static void print_hex_prefix(const char *label, const uint8_t *bytes, size_t len)
{
    size_t i;
    size_t n = len;

    if (n > 16u) {
        n = 16u;
    }
    printf("        %s", label);
    for (i = 0; i < n; i++) {
        printf("%02x", bytes[i]);
    }
    if (len > n) {
        printf("...");
    }
    printf("\n");
}

/*
 * Attacker model: can read and change the mailbox, and can try to open
 * the record with a key they chose. They do not have the session key.
 */
static int scenario_wiretap(const uint8_t *peer_pub, size_t peer_len)
{
    const uint8_t *ct = NULL;
    const uint8_t *tag = NULL;
    uint8_t aad[5];
    uint8_t guessed_key[PQC_AEAD_KEY_LEN];
    uint8_t guessed_iv[PQC_AEAD_IV_LEN];
    uint8_t guessed_plain[PQC_AES_HEX_LEN];
    size_t ct_len = 0;
    size_t n;
    const uint8_t *payload;
    int rc;
    int failures = 0;

    printf("8. Wire tap of the AES-256 key\n");
    printf("        plaintext %s\n", pqc_example_aes_hex);

    begin_session(peer_pub, peer_len);
    rc = handshake();
    failures += expect("handshake", rc, PQC_OK);
    if (rc != PQC_OK) {
        return failures;
    }
    rc = pqc_point_a_send_data(&g_point_a, &g_channel.a_to_b, &g_work,
                               (const uint8_t *)pqc_example_aes_hex, PQC_AES_HEX_LEN);
    failures += expect("A sends the key", rc, PQC_OK);
    if (rc != PQC_OK) {
        return failures;
    }

    if (g_channel.a_to_b.len < PQC_FRAME_HDR_LEN + PQC_DATA_HDR_LEN + PQC_AEAD_TAG_LEN ||
        g_channel.a_to_b.buf[0] != PQC_MSG_DATA) {
        printf("  FAIL  data frame missing\n");
        return failures + 1;
    }
    payload = g_channel.a_to_b.buf + PQC_FRAME_HDR_LEN;
    n = ((size_t)payload[2] << 8) | (size_t)payload[3];
    if (n != PQC_AES_HEX_LEN ||
        g_channel.a_to_b.len != PQC_FRAME_HDR_LEN + PQC_DATA_HDR_LEN + n + PQC_AEAD_TAG_LEN) {
        printf("  FAIL  data frame length\n");
        return failures + 1;
    }
    ct = payload + PQC_DATA_HDR_LEN;
    ct_len = n;
    tag = ct + n;
    aad[0] = PQC_MSG_DATA;
    aad[1] = payload[0];
    aad[2] = payload[1];
    aad[3] = payload[2];
    aad[4] = payload[3];
    print_hex_prefix("ciphertext ", ct, ct_len);

    if (span_contains(g_channel.a_to_b.buf, g_channel.a_to_b.len,
                      (const uint8_t *)pqc_example_aes_hex, PQC_AES_HEX_LEN)) {
        printf("  FAIL  hex key string is visible on the wire\n");
        failures++;
    } else {
        printf("  PASS  hex key string is absent from the frame\n");
    }
    if (span_contains(g_channel.a_to_b.buf, g_channel.a_to_b.len,
                      pqc_example_aes_key, PQC_AES_KEY_LEN)) {
        printf("  FAIL  raw key bytes are visible on the wire\n");
        failures++;
    } else {
        printf("  PASS  raw key bytes are absent from the frame\n");
    }

    memset(guessed_key, 0, sizeof(guessed_key));
    memset(guessed_iv, 0, sizeof(guessed_iv));
    memset(guessed_plain, 0, sizeof(guessed_plain));
    rc = pqc_aead_open(guessed_key, guessed_iv, aad, sizeof(aad),
                       ct, ct_len, tag, guessed_plain);
    failures += expect("all-zero key cannot open the record", rc, PQC_ERR_TAG);
    if (memcmp(guessed_plain, pqc_example_aes_hex, PQC_AES_HEX_LEN) == 0) {
        printf("  FAIL  guessed decrypt produced the key\n");
        failures++;
    } else {
        printf("  PASS  guessed decrypt did not produce the key\n");
    }

    rc = pqc_pipe_xor(&g_channel.a_to_b, PQC_FRAME_HDR_LEN + PQC_DATA_HDR_LEN, 0x01u);
    failures += expect("flip one ciphertext byte", rc, PQC_OK);
    rc = pqc_point_b_recv_data(&g_point_b, &g_channel.a_to_b,
                               guessed_plain, sizeof(guessed_plain), &ct_len);
    failures += expect("B rejects the modified record", rc, PQC_ERR_TAG);

    pqc_cleanse(guessed_key, sizeof(guessed_key));
    pqc_cleanse(guessed_iv, sizeof(guessed_iv));
    pqc_cleanse(guessed_plain, sizeof(guessed_plain));
    return failures;
}

static void print_budget(void)
{
    printf("Profile\n");
    printf("  KEM              %s\n", PQC_KEM_NAME);
    printf("  signature        %s\n", PQC_DSA_NAME);
    printf("  record           AES-256-GCM, HKDF-SHA-256\n");
    printf("  KEM public key   %u bytes\n", PQC_KEM_PUB_LEN);
    printf("  KEM ciphertext   %u bytes\n", PQC_KEM_CT_LEN);
    printf("  shared secret    %u bytes\n", PQC_KEM_SS_LEN);
    printf("  identity public  %u bytes\n", PQC_DSA_PUB_LEN);
    printf("  signature        %u bytes\n", PQC_DSA_SIG_LEN);
    printf("  offer payload    %u bytes\n", PQC_OFFER_LEN);
    printf("  offer on wire    %u bytes (3-byte frame header included)\n",
           PQC_FRAME_HDR_LEN + PQC_OFFER_LEN);
    printf("  max plaintext    %u bytes\n", PQC_MAX_PLAIN);
    printf("C objects (application RAM, backend arena not included)\n");
    printf("  point A          %zu bytes\n", sizeof(g_point_a));
    printf("  point B          %zu bytes\n", sizeof(g_point_b));
    printf("  work buffer      %zu bytes\n", sizeof(g_work));
    printf("  both mailboxes   %zu bytes\n", sizeof(g_channel));
    printf("\n");
}

int main(void)
{
    pqc_identity *identity = NULL;
    uint8_t peer_pub[PQC_DSA_PUB_LEN];
    size_t peer_len = sizeof(peer_pub);
    int rc;
    int failures = 0;

    printf("Two-point post-quantum link, embedded C simulation\n\n");
    print_budget();

    rc = pqc_identity_generate(&identity);
    if (rc != PQC_OK) {
        fprintf(stderr, "identity generation failed (%s)\n", status_str(rc));
        return EXIT_FAILURE;
    }
    rc = pqc_identity_export_pub(identity, peer_pub, &peer_len);
    if (rc != PQC_OK) {
        fprintf(stderr, "identity export failed (%s)\n", status_str(rc));
        pqc_identity_free(identity);
        return EXIT_FAILURE;
    }

    memset(&g_point_b, 0, sizeof(g_point_b));
    rc = pqc_point_b_init(&g_point_b, identity);
    if (rc != PQC_OK) {
        fprintf(stderr, "point B init failed (%s)\n", status_str(rc));
        pqc_identity_free(identity);
        return EXIT_FAILURE;
    }

    failures += scenario_messages(peer_pub, peer_len);
    failures += scenario_bad_signature(peer_pub, peer_len);
    failures += scenario_bad_tag(peer_pub, peer_len);
    failures += scenario_replay(peer_pub, peer_len);
    failures += scenario_wrong_identity(peer_pub, peer_len);
    failures += scenario_implicit_reject(peer_pub, peer_len);
    failures += scenario_aes256_hex(peer_pub, peer_len);
    failures += scenario_wiretap(peer_pub, peer_len);

    pqc_point_b_reset(&g_point_b);
    pqc_identity_free(identity);
    pqc_cleanse(peer_pub, sizeof(peer_pub));
    pqc_cleanse(&g_work, sizeof(g_work));
    pqc_cleanse(&g_point_a, sizeof(g_point_a));

    printf("\n");
    if (failures == 0) {
        printf("All scenarios passed.\n");
        return EXIT_SUCCESS;
    }
    printf("%d check(s) failed.\n", failures);
    return EXIT_FAILURE;
}
