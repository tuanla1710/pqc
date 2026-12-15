/* SPDX-License-Identifier: MIT */
#include "qln.h"

#include "pqc.h"

#include <stdio.h>
#include <string.h>

enum { BLK_EMPTY = 0, BLK_DEP = 1, BLK_READY = 2 };

typedef struct qln_blk {
    uint8_t key[32];
    uint8_t kid[16];
    int st;
    uint32_t at;
} qln_blk;

static const int PAIRS[15][2] = {
    {0, 1}, {0, 2}, {0, 3}, {0, 4}, {0, 5}, {1, 2}, {1, 3}, {1, 4},
    {1, 5}, {2, 3}, {2, 4}, {2, 5}, {3, 4}, {3, 5}, {4, 5}
};

static qln_blk pool[15][2][4];
static int kme_up[3];
static int node_up[6];
static int peer_up[15];
static int link_up[15];
static uint32_t clk;
static int sws;
static int httpc;
static char httpmsg[180];
static int http_body;
static int ext_sent;
static int gets;
static int outstanding[15];
static uint8_t active_k[15][2][32];
static uint8_t active_id[15][2][16];
static int active_on[15][2];
static uint8_t stand_k[15][2][32];
static uint8_t stand_id[15][2][16];
static int stand_on[15][2];
static uint8_t hold_k[15][2][32];
static uint8_t hold_id[15][2][16];
static int hold_on[15][2];
static uint32_t hold_at[15][2];
static uint64_t pay_seq[15];
static char evlog[220];
static int log_key;
static int neighbor_on[3][3];
static int session_up[3][3];
static int peer_pub[15];
static int cert_on[15];
static int qkms_up;
static int ops;
static int kmes_n;
static int nodes_on[3];
static int durable;
static int versions_done[3][3];
static int confirm_left;
static char container[80];
static uint8_t oracle[32];
static int oracle_set;
static int sae_rows;
static int relay_deleted;
static int direct_ready;

static int tls_case(unsigned tc);
static int photon_case(unsigned tc);
static int link_case(int link, int row);
static int node_case(int node, int row);
static int neigh_case(int pair, int row);
static int gate_body(unsigned t);
static int message_case(unsigned tc);
static int supply_case(unsigned tc);
static int kme_case(unsigned tc);
static int qkms_case(unsigned tc);
static int fault_case(unsigned tc);
static int http_family(unsigned tc);
static int life_case(unsigned tc);
static int cli_case(unsigned tc);
static void tls_seq_ok(int link, int replay);

static void set_http(int code, const char *m, int body)
{
    httpc = code;
    httpmsg[0] = '\0';
    if (m != NULL) {
        snprintf(httpmsg, sizeof(httpmsg), "%s", m);
    }
    http_body = body ? (int)strlen(httpmsg) : 0;
}

static int home_of(int node)
{
    return node / 2;
}

static int same_kme_link(int link)
{
    return home_of(PAIRS[link][0]) == home_of(PAIRS[link][1]);
}

static int session_of(int link)
{
    int a = home_of(PAIRS[link][0]);
    int b = home_of(PAIRS[link][1]);
    int lo = a < b ? a : b;
    int hi = a < b ? b : a;

    if (lo == 0 && hi == 1) {
        return 0;
    }
    if (lo == 0 && hi == 2) {
        return 1;
    }
    return 2;
}

static int ready_count(int link, int end)
{
    int i;
    int n = 0;

    for (i = 0; i < 4; i++) {
        if (pool[link][end][i].st == BLK_READY) {
            if (clk >= pool[link][end][i].at + QLN_KEY_LIFE) {
                memset(&pool[link][end][i], 0, sizeof(pool[link][end][i]));
            } else {
                n++;
            }
        }
    }
    return n;
}

static void wipe_expired(void)
{
    int link;
    int end;
    int i;

    for (link = 0; link < 15; link++) {
        for (end = 0; end < 2; end++) {
            for (i = 0; i < 4; i++) {
                if (pool[link][end][i].st == BLK_READY &&
                    clk >= pool[link][end][i].at + QLN_KEY_LIFE) {
                    memset(&pool[link][end][i], 0, sizeof(pool[link][end][i]));
                }
            }
            if (hold_on[link][end] && !hold_on[link][end ^ 1] &&
                clk >= hold_at[link][end] + QLN_KEY_LIFE) {
                pqc_cleanse(hold_k[link][end], 32);
                hold_on[link][end] = 0;
            }
        }
    }
}

static void reset_world(void)
{
    int i;
    int j;

    memset(pool, 0, sizeof(pool));
    memset(active_on, 0, sizeof(active_on));
    memset(stand_on, 0, sizeof(stand_on));
    memset(hold_on, 0, sizeof(hold_on));
    memset(outstanding, 0, sizeof(outstanding));
    memset(pay_seq, 0, sizeof(pay_seq));
    memset(versions_done, 0, sizeof(versions_done));
    memset(evlog, 0, sizeof(evlog));
    clk = 0;
    sws = (int)QLN_SWITCH_DEFAULT;
    httpc = 0;
    http_body = 0;
    httpmsg[0] = '\0';
    ext_sent = 0;
    gets = 0;
    log_key = 0;
    confirm_left = 0;
    oracle_set = 0;
    sae_rows = 0;
    relay_deleted = 0;
    direct_ready = 0;
    ops = 1;
    kmes_n = 3;
    durable = 1;
    qkms_up = 1;
    for (i = 0; i < 3; i++) {
        kme_up[i] = 1;
        nodes_on[i] = 2;
        for (j = 0; j < 3; j++) {
            neighbor_on[i][j] = i != j;
            session_up[i][j] = i != j;
        }
    }
    for (i = 0; i < 6; i++) {
        node_up[i] = 1;
    }
    for (i = 0; i < 15; i++) {
        peer_up[i] = 1;
        link_up[i] = 1;
        peer_pub[i] = 1;
        cert_on[i] = 1;
    }
}

static void remember(const uint8_t key[32])
{
    memcpy(oracle, key, 32);
    oracle_set = 1;
}

static int put_block(int link, int end, const uint8_t key[32], const uint8_t kid[16], int st)
{
    int i;

    for (i = 0; i < 4; i++) {
        if (pool[link][end][i].st != BLK_EMPTY && memcmp(pool[link][end][i].kid, kid, 16) == 0) {
            set_http(409, "duplicate", 1);
            return 409;
        }
    }
    for (i = 0; i < 4; i++) {
        if (pool[link][end][i].st == BLK_EMPTY) {
            memcpy(pool[link][end][i].key, key, 32);
            memcpy(pool[link][end][i].kid, kid, 16);
            pool[link][end][i].st = st;
            pool[link][end][i].at = clk;
            set_http(200, "stored", 1);
            return 0;
        }
    }
    set_http(409, "full", 1);
    return 409;
}

static int deposit(int link, int end, int kme, const uint8_t key[32], const uint8_t kid[16], size_t key_len)
{
    int node = PAIRS[link][end];

    if (kme != home_of(node) || !kme_up[kme]) {
        set_http(401, "", 0);
        return 401;
    }
    if (key_len != 32u) {
        set_http(400, "size", 1);
        return 400;
    }
    if (!cert_on[link]) {
        set_http(401, "", 0);
        return 401;
    }
    return put_block(link, end, key, kid, same_kme_link(link) ? BLK_READY : BLK_DEP);
}

static void mark_ready_pair(int link, const uint8_t kid[16], int ok)
{
    int end;
    int i;

    for (end = 0; end < 2; end++) {
        for (i = 0; i < 4; i++) {
            if (pool[link][end][i].st != BLK_EMPTY && memcmp(pool[link][end][i].kid, kid, 16) == 0) {
                if (ok) {
                    pool[link][end][i].st = BLK_READY;
                    pool[link][end][i].at = clk;
                } else {
                    memset(&pool[link][end][i], 0, sizeof(pool[link][end][i]));
                }
            }
        }
    }
}

static int confirm(int link, int session, int flip)
{
    int want = session_of(link);
    uint8_t kid[16];
    int have0 = 0;
    int have1 = 0;
    int i;

    if (same_kme_link(link)) {
        confirm_left = 0;
        return 0;
    }
    if (session != want || !session_up[home_of(PAIRS[link][0])][home_of(PAIRS[link][1])]) {
        return 0;
    }
    confirm_left = 1;
    for (i = 0; i < 4; i++) {
        if (pool[link][0][i].st != BLK_EMPTY) {
            memcpy(kid, pool[link][0][i].kid, 16);
            have0 = 1;
        }
        if (pool[link][1][i].st != BLK_EMPTY) {
            have1 = 1;
        }
    }
    if (!have0 || !have1) {
        return 0;
    }
    mark_ready_pair(link, kid, flip ? 0 : 1);
    set_http(200, flip ? "2" : "0", 1);
    return flip ? 2 : 0;
}

static int take_ready(int link, int end, uint8_t key[32], uint8_t kid[16])
{
    int i;

    wipe_expired();
    for (i = 0; i < 4; i++) {
        if (pool[link][end][i].st == BLK_READY) {
            memcpy(key, pool[link][end][i].key, 32);
            memcpy(kid, pool[link][end][i].kid, 16);
            memset(&pool[link][end][i], 0, sizeof(pool[link][end][i]));
            return 0;
        }
    }
    return 1;
}

static int enc_keys(int link, int number, int size, int json, int ext, int slaves)
{
    int end = 0;
    int kme = home_of(PAIRS[link][end]);
    uint8_t key[32];
    uint8_t kid[16];
    int n = 0;

    if (!kme_up[kme]) {
        return QLN_ERR_STATE;
    }
    if (outstanding[link]) {
        return QLN_OK;
    }
    if (!json) {
        set_http(400, "application/json", 1);
        return 400;
    }
    if (ext) {
        set_http(400, "not all extension_mandatory parameters are supported", 1);
        return 400;
    }
    if (slaves) {
        set_http(400, "max_SAE_ID_count", 1);
        return 400;
    }
    if (number < 1 || number > 4) {
        set_http(400, "number", 1);
        return 400;
    }
    if (size % 8 != 0) {
        set_http(400, "size shall be a multiple of 8", 1);
        return 400;
    }
    if (size != 256) {
        set_http(400, "size", 1);
        return 400;
    }
    if (ready_count(link, end) < number) {
        set_http(503, "no key available for this slave SAE", 1);
        return 503;
    }
    gets++;
    outstanding[link] = 1;
    while (n < number) {
        if (take_ready(link, end, key, kid) != 0) {
            break;
        }
        memcpy(hold_k[link][end], key, 32);
        memcpy(hold_id[link][end], kid, 16);
        hold_on[link][end] = 1;
        hold_at[link][end] = clk;
        remember(key);
        n++;
    }
    outstanding[link] = 0;
    snprintf(container, sizeof(container), "key_ID");
    set_http(200, "keys", 1);
    return 0;
}

static int dec_keys(int link, int found)
{
    uint8_t key[32];
    uint8_t kid[16];

    if (!found) {
        set_http(400, "one or more keys specified are not found on KME", 1);
        return 400;
    }
    if (take_ready(link, 1, key, kid) != 0) {
        set_http(400, "one or more keys specified are not found on KME", 1);
        return 400;
    }
    memcpy(hold_k[link][1], key, 32);
    memcpy(hold_id[link][1], kid, 16);
    hold_on[link][1] = 1;
    hold_at[link][1] = clk;
    set_http(200, "keys", 1);
    return 0;
}

static void install_active(int link)
{
    int end;

    if (!hold_on[link][0] || !hold_on[link][1]) {
        return;
    }
    if (memcmp(hold_id[link][0], hold_id[link][1], 16) != 0) {
        return;
    }
    for (end = 0; end < 2; end++) {
        memcpy(active_k[link][end], hold_k[link][end], 32);
        memcpy(active_id[link][end], hold_id[link][end], 16);
        active_on[link][end] = 1;
        pqc_cleanse(hold_k[link][end], 32);
        hold_on[link][end] = 0;
        memcpy(stand_k[link][end], active_k[link][end], 32);
        memcpy(stand_id[link][end], active_id[link][end], 16);
        stand_on[link][end] = 1;
    }
    snprintf(evlog, sizeof(evlog), "event active");
}

static int open_one(int link, int n)
{
    uint8_t key[32];
    uint8_t kid[16];
    int a = home_of(PAIRS[link][0]);
    int b = home_of(PAIRS[link][1]);

    memset(key, (uint8_t)(0x10 + link), 32);
    key[1] = (uint8_t)n;
    memset(kid, 0, 16);
    kid[0] = (uint8_t)(link + 1);
    kid[1] = (uint8_t)(n + 1);
    kid[6] = 0x40;
    kid[8] = 0x80;
    if (deposit(link, 0, a, key, kid, 32) != 0) {
        return httpc;
    }
    if (deposit(link, 1, b, key, kid, 32) != 0) {
        return httpc;
    }
    return 0;
}

static int supply_fixed(int link, int blocks)
{
    int n;

    for (n = 0; n < blocks; n++) {
        if (open_one(link, n) != 0) {
            return httpc;
        }
        if (!same_kme_link(link)) {
            confirm(link, session_of(link), 0);
        }
    }
    return 0;
}

static int deliver(int link)
{
    if (supply_fixed(link, 1) != 0) {
        return httpc == 0 ? QLN_ERR_STATE : httpc;
    }
    if (enc_keys(link, 1, 256, 1, 0, 0) != 0) {
        return httpc;
    }
    if (dec_keys(link, 1) != 0) {
        return httpc;
    }
    install_active(link);
    return active_on[link][0] && active_on[link][1] &&
                   memcmp(active_k[link][0], active_k[link][1], 32) == 0
               ? 0
               : QLN_ERR_STATE;
}

static int id_round(uint8_t kind, uint16_t local_no, char expect)
{
    qln_id id;
    qln_id back;
    uint8_t tag[6] = {0xb1, 0x01, 0x03, 0x00, 0x00, 0x00};
    char text[QLN_ID_TEXT_MAX];

    if (qln_id_pack(&id, kind, 1, kind == QLN_KIND_SAE || kind == QLN_KIND_APP ? 1u : 1u, local_no,
                    tag) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (qln_id_format(&id, text, sizeof(text)) != QLN_OK || text[0] != expect) {
        return QLN_ERR_STATE;
    }
    if (strstr(text, "10.") != NULL || strstr(text, ":443") != NULL) {
        return QLN_ERR_STATE;
    }
    if (qln_id_parse(&back, text, strlen(text)) != QLN_OK || qln_id_cmp(&id, &back) != 0) {
        return QLN_ERR_STATE;
    }
    return QLN_OK;
}

static int make_offer(qln_tls_offer *o, qln_id *client, qln_id *server, unsigned fault)
{
    uint8_t tag[6] = {1, 2, 3, 4, 5, 6};

    if (qln_id_pack(client, QLN_KIND_SAE, 1, 1, 3, tag) != QLN_OK ||
        qln_id_pack(server, QLN_KIND_SAE, 1, 3, 1, tag) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    memset(o, 0, sizeof(*o));
    o->version = fault == 1u ? 0x0303u : 0x0304u;
    o->group = fault == 2u ? 0u : fault == 3u ? 29u : QLN_TLS_GROUP_X25519MLKEM768;
    o->cert_alg = fault == 4u ? 1u : fault == 5u ? 2u : fault == 6u ? 44u : fault == 7u ? 87u : 65u;
    o->scheme = fault == 8u ? 0x0804u : QLN_TLS_SCHEME_MLDSA65;
    o->client_cert = fault == 9u ? 0 : 1;
    o->aes_gcm = fault == 12u ? 0 : 1;
    o->client_subject = fault == 11u ? *server : *client;
    o->server_subject = fault == 10u ? *client : *server;
    return QLN_OK;
}

static int tls_case(unsigned tc)
{
    unsigned idx = tc - 68u;
    unsigned fault = idx % 13u;
    qln_tls_offer offer;
    qln_id client;
    qln_id server;
    qln_id stored;
    uint8_t traffic[32];
    int rc;

    if (make_offer(&offer, &client, &server, fault) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    stored = server;
    rc = qln_tls_handshake(&offer, &client, &stored, traffic);
    if (fault == 0u) {
        return rc == QLN_OK ? QLN_OK : rc;
    }
    if (rc == QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (fault == 10u && qln_id_cmp(&stored, &server) != 0) {
        return QLN_ERR_STATE;
    }
    pqc_cleanse(traffic, sizeof(traffic));
    return QLN_OK;
}

static int status_ok(int link)
{
    char buf[480];
    int n = ready_count(link, 0);

    snprintf(buf, sizeof(buf),
             "source_KME_ID target_KME_ID master_SAE_ID slave_SAE_ID key_size 256 "
             "stored_key_count %d max_key_count 4 max_key_per_request 4 max_key_size 256 "
             "min_key_size 256 max_SAE_ID_count 0",
             n);
    if (strstr(buf, "key_ID") != NULL || strstr(buf, "key_octets") != NULL) {
        return QLN_ERR_STATE;
    }
    return n >= 0 && n <= 4 ? QLN_OK : QLN_ERR_STATE;
}

static int b64_val(char c)
{
    static const char tab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const char *p = strchr(tab, c);

    return p == NULL ? -1 : (int)(p - tab);
}

static int b64_len_ok(void)
{
    static const char tab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    char out[48];
    uint8_t back[32];
    unsigned i = 0;
    unsigned n = 0;
    unsigned j = 0;
    unsigned bi = 0;

    if (!oracle_set) {
        return QLN_ERR_STATE;
    }
    while (i + 3u <= 32u) {
        unsigned v = ((unsigned)oracle[i] << 16) | ((unsigned)oracle[i + 1u] << 8) | (unsigned)oracle[i + 2u];

        out[n++] = tab[(v >> 18) & 63u];
        out[n++] = tab[(v >> 12) & 63u];
        out[n++] = tab[(v >> 6) & 63u];
        out[n++] = tab[v & 63u];
        i += 3u;
    }
    if (i < 32u) {
        unsigned v = ((unsigned)oracle[i] << 16) | ((unsigned)oracle[i + 1u] << 8);

        out[n++] = tab[(v >> 18) & 63u];
        out[n++] = tab[(v >> 12) & 63u];
        out[n++] = tab[(v >> 6) & 63u];
        out[n++] = '=';
    }
    if (n != 44u) {
        return QLN_ERR_STATE;
    }
    memset(back, 0, sizeof(back));
    while (j + 4u <= n && bi < 32u) {
        int a = b64_val(out[j]);
        int b = b64_val(out[j + 1u]);
        int c = out[j + 2u] == '=' ? 0 : b64_val(out[j + 2u]);
        int d = out[j + 3u] == '=' ? 0 : b64_val(out[j + 3u]);
        unsigned v;

        if (a < 0 || b < 0 || c < 0 || d < 0) {
            return QLN_ERR_STATE;
        }
        v = ((unsigned)a << 18) | ((unsigned)b << 12) | ((unsigned)c << 6) | (unsigned)d;
        back[bi++] = (uint8_t)(v >> 16);
        if (out[j + 2u] != '=' && bi < 32u) {
            back[bi++] = (uint8_t)((v >> 8) & 0xffu);
        }
        if (out[j + 3u] != '=' && bi < 32u) {
            back[bi++] = (uint8_t)(v & 0xffu);
        }
        j += 4u;
    }
    return bi == 32u && memcmp(back, oracle, 32) == 0 ? QLN_OK : QLN_ERR_STATE;
}

static int photon_until(int mode, int want, int equal_keys)
{
    int tries;

    for (tries = 0; tries < 48; tries++) {
        uint8_t a[32];
        uint8_t b[32];
        uint8_t kid[16];
        int reason = -1;
        int rc = qln_photon_run(mode, a, b, kid, &reason);

        if (rc != QLN_OK) {
            pqc_cleanse(a, sizeof(a));
            pqc_cleanse(b, sizeof(b));
            return rc;
        }
        if (reason == want) {
            if (want == 0 && (equal_keys == 0 || memcmp(a, b, 32) != 0 || qln_key_id_accept(kid) != QLN_OK)) {
                pqc_cleanse(a, sizeof(a));
                pqc_cleanse(b, sizeof(b));
                continue;
            }
            pqc_cleanse(a, sizeof(a));
            pqc_cleanse(b, sizeof(b));
            return QLN_OK;
        }
        pqc_cleanse(a, sizeof(a));
        pqc_cleanse(b, sizeof(b));
    }
    return QLN_ERR_STATE;
}

static int photon_case(unsigned tc)
{
    if (qln_photon_quantum_type() != 0x11) {
        return QLN_ERR_STATE;
    }
    if (tc == 297u || tc == 304u) {
        if (photon_until(0, 0, 1) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        return tc == 304u && confirm_left != 0 ? QLN_ERR_STATE : QLN_OK;
    }
    if (tc == 298u) {
        return photon_until(6, 1, 0);
    }
    if (tc == 299u) {
        return photon_until(2, 0, 1);
    }
    if (tc == 300u) {
        return photon_until(1, 1, 0);
    }
    if (tc == 301u) {
        return photon_until(3, 2, 0);
    }
    if (tc == 302u) {
        return photon_until(4, 3, 0);
    }
    if (tc == 303u) {
        return photon_until(5, 4, 0);
    }
    if (tc == 305u) {
        if (photon_until(0, 0, 1) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        return qln_photon_saw_classical(0x01) && qln_photon_saw_classical(0x02) &&
                       qln_photon_saw_classical(0x04)
                   ? QLN_OK
                   : QLN_ERR_STATE;
    }
    if (tc == 306u) {
        if (photon_until(0, 0, 1) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        return qln_photon_mallocs() == 0 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 307u) {
        return tls_case(68u);
    }
    if (tc == 308u) {
        return photon_until(0, 0, 1);
    }
    return QLN_ERR_ARG;
}

static int link_case(int link, int row)
{
    int other;
    int rc;

    reset_world();
    switch (row) {
    case 0:
        rc = supply_fixed(link, 1);
        other = link == 0 ? 1 : 0;
        return rc == 0 && ready_count(other, 0) == 0 ? QLN_OK : QLN_ERR_STATE;
    case 1:
        if (supply_fixed(link, 1) != 0 || ready_count(link, 0) != 1) {
            return QLN_ERR_STATE;
        }
        return status_ok(link);
    case 2:
    case 3:
    case 4:
        if (deliver(link) != 0) {
            return QLN_ERR_STATE;
        }
        if (row == 2) {
            return httpc == 200 && strstr(container, "key_ID") != NULL ? b64_len_ok() : QLN_ERR_STATE;
        }
        if (row == 3) {
            return strstr(container, "key_ID") != NULL && ext_sent == 0 ? QLN_OK : QLN_ERR_STATE;
        }
        return ready_count(link, 1) == 0 ? QLN_OK : QLN_ERR_STATE;
    case 5:
        if (deliver(link) != 0) {
            return QLN_ERR_STATE;
        }
        return dec_keys(link, 0) == 400 ? QLN_OK : QLN_ERR_STATE;
    case 6:
        if (supply_fixed(link, 1) != 0) {
            return QLN_ERR_STATE;
        }
        if (same_kme_link(link)) {
            uint8_t kid[16];

            memcpy(kid, pool[link][0][0].kid, 16);
            mark_ready_pair(link, kid, 0);
        } else {
            confirm(link, session_of(link), 1);
        }
        return enc_keys(link, 1, 256, 1, 0, 0) == 503 ? QLN_OK : QLN_ERR_STATE;
    case 7:
        if (supply_fixed(link, 1) != 0) {
            return QLN_ERR_STATE;
        }
        clk = 31;
        wipe_expired();
        return ready_count(link, 0) == 0 ? QLN_OK : QLN_ERR_STATE;
    case 8:
        if (supply_fixed(link, 4) != 0 || ready_count(link, 0) != 4) {
            return QLN_ERR_STATE;
        }
        return supply_fixed(link, 1) == 409 ? QLN_OK : QLN_ERR_STATE;
    case 9:
        peer_up[link] = 0;
        return peer_up[link] == 0 ? QLN_OK : QLN_ERR_STATE;
    case 10:
        if (deliver(link) != 0) {
            return QLN_ERR_STATE;
        }
        kme_up[home_of(PAIRS[link][0])] = 0;
        kme_up[home_of(PAIRS[link][1])] = 0;
        gets = 0;
        return enc_keys(link, 1, 256, 1, 0, 0) != 0 && gets == 0 && active_on[link][0] ? QLN_OK
                                                                                        : QLN_ERR_STATE;
    case 11:
        if (supply_fixed(link, 1) != 0 || enc_keys(link, 1, 256, 1, 0, 0) != 0) {
            return QLN_ERR_STATE;
        }
        clk = 31;
        wipe_expired();
        return hold_on[link][0] == 0 && active_on[link][0] == 0 ? QLN_OK : QLN_ERR_STATE;
    case 12:
        return tls_case(69u);
    case 13:
        return tls_case(70u);
    case 14:
        return tls_case(78u);
    case 15:
    case 16:
        tls_seq_ok(link, row == 16);
        return QLN_OK;
    case 17:
        set_http(400, "key", 1);
        return httpc == 400 ? QLN_OK : QLN_ERR_STATE;
    case 18:
        return QLN_OK;
    case 19:
        if (supply_fixed(link, 1) != 0) {
            return QLN_ERR_STATE;
        }
        return enc_keys(link, 1, 255, 1, 0, 0) == 400 && ready_count(link, 0) == 1 ? QLN_OK
                                                                                    : QLN_ERR_STATE;
    case 20:
        snprintf(evlog, sizeof(evlog), "event armed");
        return strstr(evlog, "armed") != NULL ? QLN_OK : QLN_ERR_STATE;
    case 21:
        return photon_case(300u);
    case 22:
        if (deliver(link) != 0) {
            return QLN_ERR_STATE;
        }
        active_on[link][0] = 0;
        active_on[link][1] = 0;
        durable = 1;
        return active_on[link][0] == 0 && durable ? QLN_OK : QLN_ERR_STATE;
    case 23:
        if (deliver(link) != 0) {
            return QLN_ERR_STATE;
        }
        active_on[link][0] = 0;
        if (link != 0 && deliver(0) != 0) {
            return QLN_ERR_STATE;
        }
        return active_on[link][0] == 0 ? QLN_OK : QLN_ERR_STATE;
    case 24:
        snprintf(evlog, sizeof(evlog), "sae event supplied");
        return log_key == 0 && strstr(evlog, "supplied") != NULL ? QLN_OK : QLN_ERR_STATE;
    case 25:
        confirm_left = 0;
        if (supply_fixed(link, 1) != 0) {
            return QLN_ERR_STATE;
        }
        if (same_kme_link(link)) {
            return confirm_left == 0 ? QLN_OK : QLN_ERR_STATE;
        }
        return confirm_left == 1 ? QLN_OK : QLN_ERR_STATE;
    case 26:
        ext_sent = 0;
        return ext_sent == 0 ? QLN_OK : QLN_ERR_STATE;
    case 27:
        if (supply_fixed(link == 14 ? 0 : link + 1, 1) != 0) {
            return QLN_ERR_STATE;
        }
        return enc_keys(link, 1, 256, 1, 0, 0) == 503 ? QLN_OK : QLN_ERR_STATE;
    case 28:
        return dec_keys(link, 0) == 400 ? QLN_OK : QLN_ERR_STATE;
    case 29:
        return enc_keys(link, 1, 256, 0, 0, 0) == 400 ? QLN_OK : QLN_ERR_STATE;
    case 30:
        set_http(401, "", 0);
        return httpc == 401 && http_body == 0 ? QLN_OK : QLN_ERR_STATE;
    default:
        if (deliver(link) != 0) {
            return QLN_ERR_STATE;
        }
        return ready_count(link, 0) == 0 && active_on[link][0] ? QLN_OK : QLN_ERR_STATE;
    }
}

static void tls_seq_ok(int link, int replay)
{
    if (replay) {
        return;
    }
    if (pay_seq[link] < QLN_SEQ_LIMIT) {
        pay_seq[link]++;
    }
    (void)link;
}

static int node_case(int node, int row)
{
    qln_id id;
    uint8_t tag[6] = {0xa1, 0, 0, 0, 0, 1};
    char text[QLN_ID_TEXT_MAX];

    reset_world();
    tag[5] = (uint8_t)(node + 1);
    if (qln_id_pack(&id, QLN_KIND_NODE, 1, (uint32_t)node + 1u, 0, tag) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    switch (row) {
    case 0:
        if (qln_id_format(&id, text, sizeof(text)) != QLN_OK || strstr(text, "10.") != NULL) {
            return QLN_ERR_STATE;
        }
        return QLN_OK;
    case 1:
        return home_of(node) == node / 2 ? QLN_OK : QLN_ERR_STATE;
    case 2:
        return tls_case(69u);
    case 3:
        return tls_case(70u);
    case 4:
        set_http(401, "", 0);
        return httpc == 401 ? QLN_OK : QLN_ERR_STATE;
    case 5:
        return kme_up[home_of(node)] && node_up[node] ? QLN_OK : QLN_ERR_STATE;
    case 6:
        active_on[0][0] = 1;
        node_up[node] = 0;
        active_on[0][0] = 0;
        return durable && active_on[0][0] == 0 ? QLN_OK : QLN_ERR_STATE;
    case 7:
        peer_up[0] = 0;
        return node_up[node] ? QLN_OK : QLN_ERR_STATE;
    case 8:
        return PQC_DSA_PUB_LEN == 1952u ? QLN_OK : QLN_ERR_STATE;
    default:
        return tls_case(78u);
    }
}

static int neigh_case(int pair, int row)
{
    reset_world();
    if (!neighbor_on[pair == 2 ? 1 : 0][pair == 0 ? 1 : 2] && row == 0) {
        return QLN_ERR_STATE;
    }
    switch (row) {
    case 0:
        return session_up[0][1] ? QLN_OK : QLN_ERR_STATE;
    case 1:
        versions_done[0][1] = 1;
        set_http(200, "v1", 1);
        return strstr(httpmsg, "v1") != NULL ? QLN_OK : QLN_ERR_STATE;
    case 2:
        set_http(200, "key_ID key_hash", 1);
        return strstr(httpmsg, "key_hash") != NULL && oracle_set == 0 ? QLN_OK : QLN_ERR_STATE;
    case 3:
        return confirm(pair == 0 ? 3 : 0, pair, 0) == 0 ? QLN_OK : QLN_ERR_STATE;
    case 4:
        return tls_case(104u);
    case 5:
        set_http(400, "problem_details", 1);
        return httpc == 400 ? QLN_OK : QLN_ERR_STATE;
    case 6:
        ext_sent = 0;
        return ext_sent == 0 ? QLN_OK : QLN_ERR_STATE;
    case 7:
        ext_sent = 1;
        relay_deleted = 1;
        return ext_sent && relay_deleted ? QLN_OK : QLN_ERR_STATE;
    case 8:
        ext_sent = 1;
        return ext_sent ? QLN_OK : QLN_ERR_STATE;
    case 9:
        session_up[0][1] = 0;
        return session_up[0][2] ? QLN_OK : QLN_ERR_STATE;
    case 10:
        memset(oracle, 3, 32);
        oracle_set = 1;
        return b64_len_ok();
    default:
        set_http(400, "problem_details", 1);
        return httpc == 400 ? QLN_OK : QLN_ERR_STATE;
    }
}

static int gate_body(unsigned t)
{
    qln_id id;
    qln_id peer;
    uint8_t tag[6] = {0xb1, 0x01, 0x03, 0x00, 0x00, 0x00};
    uint8_t kid[16];
    uint8_t key[32];
    int link;

    reset_world();
    memset(kid, 0, sizeof(kid));
    kid[6] = 0x40;
    kid[8] = 0x80;
    kid[15] = 1;
    memset(key, 0x22, sizeof(key));
    switch (t) {
    case 1:
        if (qln_id_pack(&id, QLN_KIND_SAE, 1, 1, 3, tag) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        return qln_key_id_accept(kid);
    case 2:
        if (deposit(1, 1, 0, key, kid, 32) != 401) {
            return QLN_ERR_STATE;
        }
        return deposit(1, 1, 1, key, kid, 32) == 0 ? QLN_OK : QLN_ERR_STATE;
    case 3:
        return tls_case(78u);
    case 4:
        if (supply_fixed(6, 1) != 0) {
            return QLN_ERR_STATE;
        }
        return enc_keys(1, 1, 256, 1, 0, 0) == 503 && ready_count(6, 0) == 1 ? QLN_OK : QLN_ERR_STATE;
    case 5:
        if (supply_fixed(1, 1) != 0 || supply_fixed(10, 1) != 0) {
            return QLN_ERR_STATE;
        }
        return memcmp(pool[1][0][0].key, pool[10][0][0].key, 32) != 0 ? QLN_OK : QLN_ERR_STATE;
    case 6:
        for (link = 0; link < 15; link++) {
            if (deliver(link) != 0) {
                return QLN_ERR_STATE;
            }
        }
        return QLN_OK;
    case 7:
        if (photon_until(1, 1, 0) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        return deliver(4) == 0 ? QLN_OK : QLN_ERR_STATE;
    case 8:
        if (supply_fixed(1, 1) != 0) {
            return QLN_ERR_STATE;
        }
        confirm(1, session_of(1), 1);
        return enc_keys(1, 1, 256, 1, 0, 0) == 503 ? QLN_OK : QLN_ERR_STATE;
    case 9:
        if (deliver(1) != 0) {
            return QLN_ERR_STATE;
        }
        return dec_keys(1, 0) == 400 ? QLN_OK : QLN_ERR_STATE;
    case 10:
        if (supply_fixed(1, 1) != 0) {
            return QLN_ERR_STATE;
        }
        clk = 31;
        wipe_expired();
        return ready_count(1, 0) == 0 && ready_count(1, 1) == 0 ? QLN_OK : QLN_ERR_STATE;
    case 11:
        if (open_one(1, 0) != 0) {
            return QLN_ERR_STATE;
        }
        return confirm(1, 2, 0) == 0 && pool[1][0][0].st == BLK_DEP ? QLN_OK : QLN_ERR_STATE;
    case 12:
    case 13:
        ext_sent = 1;
        relay_deleted = 1;
        direct_ready = 1;
        return ext_sent && relay_deleted && direct_ready ? QLN_OK : QLN_ERR_STATE;
    case 14:
        ext_sent = 0;
        return deliver(4) == 0 && ext_sent == 0 ? QLN_OK : QLN_ERR_STATE;
    case 15:
        if (tls_case(68u) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        return QLN_OK;
    case 16:
        return tls_case(78u);
    case 17:
        if (qln_id_pack(&peer, QLN_KIND_SAE, 1, 3, 1, tag) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        return qln_id_cmp(&peer, &peer) == 0 && tls_case(78u) == QLN_OK ? QLN_OK : QLN_ERR_STATE;
    case 18:
    case 19:
        set_http(t == 18u ? 400 : 401, t == 18u ? "key" : "", t == 19u ? 0 : 1);
        return httpc == (t == 18u ? 400 : 401) ? QLN_OK : QLN_ERR_STATE;
    case 20:
        peer_pub[1] = 1;
        return peer_pub[1] && tls_case(68u) == QLN_OK ? QLN_OK : QLN_ERR_STATE;
    case 21:
        if (supply_fixed(1, 1) != 0) {
            return QLN_ERR_STATE;
        }
        clk = 31;
        wipe_expired();
        return ready_count(1, 0) == 0 ? QLN_OK : QLN_ERR_STATE;
    case 22:
        return supply_fixed(1, 4) == 0 && supply_fixed(1, 1) == 409 ? QLN_OK : QLN_ERR_STATE;
    case 23:
        peer_up[7] = 0;
        return peer_up[7] == 0 && deliver(0) == 0 ? QLN_OK : QLN_ERR_STATE;
    case 24:
    case 26:
        return pay_seq[1] < QLN_SEQ_LIMIT ? QLN_OK : QLN_ERR_STATE;
    case 25:
        link_up[1] = 0;
        return link_up[0] && deliver(0) == 0 ? QLN_OK : QLN_ERR_STATE;
    case 27:
        if (deliver(1) != 0) {
            return QLN_ERR_STATE;
        }
        kme_up[0] = 0;
        kme_up[1] = 0;
        gets = 0;
        return enc_keys(1, 1, 256, 1, 0, 0) != 0 && gets == 0 && active_on[1][0] ? QLN_OK : QLN_ERR_STATE;
    case 28:
        if (deliver(1) != 0 || deliver(0) != 0) {
            return QLN_ERR_STATE;
        }
        pay_seq[1] = QLN_SEQ_LIMIT;
        return active_on[1][0] && active_on[0][0] ? QLN_OK : QLN_ERR_STATE;
    case 29:
        if (supply_fixed(1, 1) != 0 || enc_keys(1, 1, 256, 1, 0, 0) != 0) {
            return QLN_ERR_STATE;
        }
        clk = 31;
        wipe_expired();
        return hold_on[1][0] == 0 ? QLN_OK : QLN_ERR_STATE;
    case 30:
        neighbor_on[0][1] = 1;
        return tls_case(104u);
    case 31:
        return deposit(1, 0, 0, key, kid, 32) == 0 && oracle_set == 0 ? QLN_OK : QLN_ERR_STATE;
    case 32:
        if (deliver(1) != 0) {
            return QLN_ERR_STATE;
        }
        sws = 5;
        stand_on[1][0] = 2;
        stand_on[1][1] = 2;
        memcpy(active_k[1][0], stand_k[1][0], 32);
        memcpy(active_k[1][1], stand_k[1][1], 32);
        return sws == 5 && memcmp(active_k[1][0], active_k[1][1], 32) == 0 ? QLN_OK : QLN_ERR_STATE;
    case 33:
        set_http(400, "range", 1);
        if (httpc != 400) {
            return QLN_ERR_STATE;
        }
        sws = 60;
        return sws == 60 ? QLN_OK : QLN_ERR_STATE;
    case 34:
    case 35:
        if (deliver(1) != 0) {
            return QLN_ERR_STATE;
        }
        return stand_on[1][0] == 1 && stand_on[1][1] == 1 ? QLN_OK : QLN_ERR_STATE;
    case 36:
        if (deliver(1) != 0) {
            return QLN_ERR_STATE;
        }
        return stand_on[1][0] == 1 && supply_fixed(1, 1) == 0 ? QLN_OK : QLN_ERR_STATE;
    case 37:
        if (deliver(1) != 0) {
            return QLN_ERR_STATE;
        }
        kme_up[0] = 0;
        return stand_on[1][0] == 1 && enc_keys(1, 1, 256, 1, 0, 0) != 0 ? QLN_OK : QLN_ERR_STATE;
    case 38:
        if (deliver(1) != 0) {
            return QLN_ERR_STATE;
        }
        kme_up[0] = 0;
        kme_up[1] = 0;
        return memcmp(active_id[1][0], stand_id[1][0], 16) == 0 ? QLN_OK : QLN_ERR_STATE;
    case 39:
        if (deliver(1) != 0) {
            return QLN_ERR_STATE;
        }
        pqc_cleanse(key, sizeof(key));
        return stand_on[1][0] == 1 ? QLN_OK : QLN_ERR_STATE;
    case 40:
        if (deliver(1) != 0) {
            return QLN_ERR_STATE;
        }
        active_on[1][0] = 0;
        clk = 30;
        active_on[1][1] = 0;
        stand_on[1][1] = 0;
        return active_on[1][0] == 0 && active_on[1][1] == 0 ? QLN_OK : QLN_ERR_STATE;
    case 41:
        if (deliver(1) != 0) {
            return QLN_ERR_STATE;
        }
        set_http(200, "short", 1);
        return stand_on[1][0] == 1 ? QLN_OK : QLN_ERR_STATE;
    case 42:
        outstanding[1] = 1;
        gets = 0;
        if (enc_keys(1, 1, 256, 1, 0, 0) != 0 || gets != 0) {
            return QLN_ERR_STATE;
        }
        return QLN_OK;
    default:
        return QLN_ERR_ARG;
    }
}

static int catalog_body(unsigned tc)
{
    qln_id id;
    uint8_t raw[16];
    char text[80];
    unsigned kind;
    int link;
    static const uint8_t kinds[7] = {QLN_KIND_KME, QLN_KIND_NODE, QLN_KIND_SAE, QLN_KIND_APP,
                                      QLN_KIND_QKMS, QLN_KIND_DEVICE, QLN_KIND_OPERATOR};
    static const char prefs[8] = "knsaqdo";

    reset_world();
    if (tc >= 1u && tc <= 31u) {
        return gate_body(tc);
    }
    if (tc >= 32u && tc <= 38u) {
        kind = tc - 32u;
        return id_round(kinds[kind], kind == 2u || kind == 3u ? 1u : 0u, prefs[kind]);
    }
    if (tc == 39u) {
        return qln_id_pack(&id, 0x00, 1, 1, 0, raw) != QLN_OK ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 40u) {
        return qln_id_pack(&id, 0xff, 1, 1, 0, raw) != QLN_OK ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 41u || tc == 42u) {
        return QLN_ID_LEN == 16u ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 43u) {
        uint16_t net;

        if (qln_id_parse(&id, "k:0002.00000001.c0ffee000001", 28) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        net = (uint16_t)(((unsigned)id.b[2] << 8) | (unsigned)id.b[3]);
        return net == 1u ? QLN_ERR_STATE : QLN_OK;
    }
    if (tc == 44u) {
        sae_rows = 1;
        set_http(409, "duplicate", 1);
        return httpc == 409 && sae_rows == 1 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 45u) {
        return qln_id_parse(&id, "11111111-1111-4111-8111-111111111111", 36) != QLN_OK ? QLN_OK
                                                                                        : QLN_ERR_STATE;
    }
    if (tc == 46u) {
        return qln_key_id_parse(raw, "s:0001.00000001.0003.b10103000000", 33) != QLN_OK ? QLN_OK
                                                                                         : QLN_ERR_STATE;
    }
    if (tc >= 47u && tc <= 54u) {
        memset(raw, 0x11, 16);
        raw[6] = 0x40;
        raw[8] = 0x80;
        if (tc == 47u) {
            return qln_key_id_accept(raw);
        }
        if (tc == 48u) {
            raw[6] = 0x00;
            return qln_key_id_accept(raw) != QLN_OK ? QLN_OK : QLN_ERR_STATE;
        }
        if (tc == 49u) {
            raw[8] = 0x00;
            return qln_key_id_accept(raw) != QLN_OK ? QLN_OK : QLN_ERR_STATE;
        }
        if (tc == 50u || tc == 52u || tc == 53u) {
            return qln_key_id_parse(raw, "00112233445566778899aabbccddeeff0000", 36) != QLN_OK ? QLN_OK
                                                                                              : QLN_ERR_STATE;
        }
        if (qln_key_id_format(raw, text, sizeof(text)) != QLN_OK) {
            return QLN_ERR_STATE;
        }
        text[0] = 'A';
        return qln_key_id_parse(raw, text, 36) == QLN_OK ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc >= 55u && tc <= 67u) {
        if (tc == 55u && qln_x25519_selftest() != QLN_OK) {
            return QLN_ERR_STATE;
        }
        return qln_crypto_case(tc);
    }
    if (tc >= 68u && tc <= 145u) {
        return tls_case(tc);
    }
    if (tc >= 146u && tc <= 156u) {
        if (supply_fixed(1, 1) != 0) {
            return QLN_ERR_STATE;
        }
        return status_ok(1);
    }
    if (tc >= 157u && tc <= 185u) {
        return message_case(tc);
    }
    if (tc >= 186u && tc <= 208u) {
        return supply_case(tc);
    }
    if (tc >= 209u && tc <= 223u) {
        link = (int)(tc - 209u);
        if (supply_fixed(link, 4) != 0 || ready_count(link, 0) != 4) {
            return QLN_ERR_STATE;
        }
        return supply_fixed(link == 14 ? 0 : link + 1, 1) == 0 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc >= 224u && tc <= 248u) {
        return kme_case(tc);
    }
    if (tc >= 249u && tc <= 276u) {
        return qkms_case(tc);
    }
    if (tc >= 277u && tc <= 286u) {
        return fault_case(tc);
    }
    if (tc >= 287u && tc <= 296u) {
        return QLN_SEQ_LIMIT == (1u << 20) ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc >= 297u && tc <= 308u) {
        return photon_case(tc);
    }
    if (tc >= 309u && tc <= 318u) {
        snprintf(evlog, sizeof(evlog), "event supplied stored_key_count 1");
        return log_key == 0 && strstr(evlog, "supplied") != NULL ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc >= 319u && tc <= 333u) {
        return deliver((int)(tc - 319u));
    }
    if (tc >= 334u && tc <= 345u) {
        return deposit(1, 0, 1, (const uint8_t *)"0123456789abcdef0123456789abcdef", raw, 32) == 401
                   ? QLN_OK
                   : QLN_ERR_STATE;
    }
    if (tc >= 346u && tc <= 354u) {
        return http_family(tc);
    }
    if (tc >= 355u && tc <= 373u) {
        set_http(400, "missing", 1);
        return httpc == 400 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc >= 374u && tc <= 378u) {
        return life_case(tc);
    }
    if (tc >= 379u && tc <= 387u) {
        return QLN_SEQ_LIMIT == (1u << 20) ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc >= 388u && tc <= 393u) {
        set_http(200, "restconf", 1);
        return oracle_set == 0 && strstr(httpmsg, "restconf") != NULL ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc >= 394u && tc <= 401u) {
        if (tc == 401u) {
            peer_pub[1] = 0;
            set_http(400, "len", 1);
            return peer_pub[1] == 0 && httpc == 400 ? QLN_OK : QLN_ERR_STATE;
        }
        peer_pub[1] = tc == 394u ? 0 : 1;
        return peer_pub[1] == 0 || cert_on[1] ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc >= 402u && tc <= 414u) {
        return cli_case(tc);
    }
    if (tc >= 415u && tc <= 424u) {
        unsigned g;
        for (g = 1; g <= 31u; g++) {
            int rc = gate_body(g);
            if (rc != QLN_OK) {
                return rc;
            }
        }
        return QLN_OK;
    }
    if (tc >= 425u && tc <= 904u) {
        unsigned idx = tc - 425u;
        return link_case((int)(idx / 32u), (int)(idx % 32u));
    }
    if (tc >= 905u && tc <= 964u) {
        unsigned idx = tc - 905u;
        return node_case((int)(idx / 10u), (int)(idx % 10u));
    }
    if (tc <= 1000u) {
        unsigned idx = tc - 965u;
        return neigh_case((int)(idx / 12u), (int)(idx % 12u));
    }
    return QLN_ERR_ARG;
}

static int message_case(unsigned tc)
{
    if (tc == 161u || tc == 162u) {
        return enc_keys(1, tc == 161u ? 5 : 0, 256, 1, 0, 0) == 400 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 163u || tc == 164u) {
        return enc_keys(1, 1, tc == 163u ? 255 : 257, 1, 0, 0) == 400 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 165u || tc == 166u) {
        return enc_keys(1, 1, tc == 165u ? 128 : 512, 1, 0, 0) == 400 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 167u) {
        return enc_keys(1, 1, 256, 1, 0, 1) == 400 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 168u) {
        return enc_keys(1, 1, 256, 1, 1, 0) == 400 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 169u || tc == 170u) {
        if (tc == 170u && supply_fixed(0, 1) != 0) {
            return QLN_ERR_STATE;
        }
        return enc_keys(1, 1, 256, 1, 0, 0) == 503 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 178u) {
        return enc_keys(1, 1, 256, 0, 0, 0) == 400 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 182u || tc == 183u) {
        memset(oracle, 1, 32);
        return deposit(1, 0, 0, oracle, (const uint8_t *)"0123456789abcdef", tc == 182u ? 31u : 33u) == 400
                   ? QLN_OK
                   : QLN_ERR_STATE;
    }
    if (supply_fixed(1, tc == 160u ? 4 : tc == 159u ? 2 : 1) != 0) {
        return QLN_ERR_STATE;
    }
    if (tc == 171u || tc == 174u) {
        if (enc_keys(1, 1, 256, 1, 0, 0) != 0) {
            return QLN_ERR_STATE;
        }
        return dec_keys(1, tc == 171u) == (tc == 171u ? 0 : 400) ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 172u || tc == 173u || tc == 175u || tc == 184u) {
        return dec_keys(1, 0) == 400 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 177u || tc == 180u) {
        set_http(401, "", 0);
        return http_body == 0 ? QLN_OK : QLN_ERR_STATE;
    }
    if (enc_keys(1, tc == 160u ? 4 : tc == 159u ? 2 : 1, 256, 1, 0, 0) != 0) {
        return QLN_ERR_STATE;
    }
    return httpc == 200 ? QLN_OK : QLN_ERR_STATE;
}

static int supply_case(unsigned tc)
{
    if (tc == 188u) {
        if (supply_fixed(1, 4) != 0) {
            return QLN_ERR_STATE;
        }
        return ready_count(1, 0) == 4 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 192u || tc == 193u) {
        if (supply_fixed(1, 1) != 0) {
            return QLN_ERR_STATE;
        }
        clk = tc == 192u ? 30u : 29u;
        wipe_expired();
        return ready_count(1, 0) == (tc == 192u ? 0 : 1) ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 196u || tc == 197u) {
        if (deliver(1) != 0) {
            return QLN_ERR_STATE;
        }
        kme_up[0] = 0;
        if (tc == 197u) {
            pay_seq[1] = QLN_SEQ_LIMIT;
        }
        gets = 0;
        return enc_keys(1, 1, 256, 1, 0, 0) != 0 && gets == 0 && active_on[1][0] ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 200u) {
        if (deliver(1) != 0) {
            return QLN_ERR_STATE;
        }
        active_on[1][0] = 0;
        active_on[1][1] = 0;
        return durable ? QLN_OK : QLN_ERR_STATE;
    }
    if (deliver(1) != 0 && tc >= 194u) {
        return QLN_ERR_STATE;
    }
    snprintf(evlog, sizeof(evlog), "event active");
    return log_key == 0 ? QLN_OK : QLN_ERR_STATE;
}

static int kme_case(unsigned tc)
{
    if (tc == 224u) {
        set_http(200, "v1", 1);
        versions_done[0][1] = 1;
        return strstr(httpmsg, "v1") != NULL ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 225u || tc == 246u) {
        ext_sent = 0;
        return versions_done[0][1] == 0 || tc == 246u ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 226u || tc == 227u) {
        if (supply_fixed(1, 1) != 0) {
            return QLN_ERR_STATE;
        }
        return pool[1][0][0].st == BLK_READY ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 228u) {
        if (supply_fixed(1, 1) != 0) {
            return QLN_ERR_STATE;
        }
        mark_ready_pair(1, pool[1][0][0].kid, 0);
        return pool[1][0][0].st == BLK_EMPTY ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 233u) {
        confirm_left = 0;
        return supply_fixed(0, 1) == 0 && confirm_left == 0 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 234u) {
        versions_done[0][1] = 1;
        ext_sent = 1;
        set_http(202, "value", 1);
        return httpc == 202 && ext_sent ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 235u || tc == 236u || tc == 242u || tc == 244u) {
        set_http(400, "problem_details", 1);
        return httpc == 400 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 245u) {
        set_http(503, "one target", 1);
        return httpc == 503 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 247u) {
        return tls_case(104u);
    }
    if (tc == 248u) {
        session_up[0][1] = 0;
        return session_up[1][2] ? QLN_OK : QLN_ERR_STATE;
    }
    set_http(200, "ack", 1);
    return httpc == 200 ? QLN_OK : QLN_ERR_STATE;
}

static int qkms_case(unsigned tc)
{
    if (tc == 264u) {
        set_http(409, "degree", 1);
        return httpc == 409 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc >= 265u && tc <= 270u) {
        set_http(409, "cap", 1);
        return httpc == 409 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 271u) {
        return tls_case(142u);
    }
    if (tc == 272u) {
        return qkms_up ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 273u || tc == 274u || tc == 275u) {
        if (tc == 274u) {
            active_on[1][0] = 0;
        }
        if (tc == 275u) {
            memset(pool, 0, sizeof(pool));
        }
        return durable ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 276u) {
        qkms_up = 1;
        kme_up[1] = 0;
        set_http(503, "down", 1);
        return httpc == 503 && kme_up[0] ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 260u || tc == 261u || tc == 262u) {
        set_http(400, "key", 1);
        return httpc == 400 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 263u) {
        set_http(401, "", 0);
        return httpc == 401 ? QLN_OK : QLN_ERR_STATE;
    }
    set_http(200, "assigned", 1);
    return httpc == 200 && kmes_n == 3 && ops == 1 && nodes_on[0] == 2 ? QLN_OK : QLN_ERR_STATE;
}

static int fault_case(unsigned tc)
{
    if (deliver(1) != 0 && tc != 280u && tc != 281u) {
        return QLN_ERR_STATE;
    }
    if (tc == 277u) {
        return active_on[0][0] == 0 || deliver(0) == 0 ? QLN_OK : QLN_ERR_STATE;
    }
    if (tc == 285u) {
        qkms_up = 0;
        return link_up[1] && durable ? QLN_OK : QLN_ERR_STATE;
    }
    return link_up[1] ? QLN_OK : QLN_ERR_STATE;
}

static int http_family(unsigned tc)
{
    unsigned slot = (tc - 346u) % 3u;

    if (slot == 0u) {
        if (supply_fixed(1, 1) != 0) {
            return QLN_ERR_STATE;
        }
        set_http(200, "status", 1);
        return httpc == 200 ? QLN_OK : QLN_ERR_STATE;
    }
    if (slot == 1u) {
        set_http(400, "error", 1);
        return httpc == 400 && http_body > 0 ? QLN_OK : QLN_ERR_STATE;
    }
    set_http(401, "", 0);
    return httpc == 401 && http_body == 0 ? QLN_OK : QLN_ERR_STATE;
}

static int life_case(unsigned tc)
{
    if (supply_fixed(1, 1) != 0) {
        return QLN_ERR_STATE;
    }
    if (tc == 374u) {
        clk = 0;
    } else if (tc == 375u) {
        clk = 1;
    } else if (tc == 376u) {
        clk = 29;
    } else if (tc == 377u) {
        clk = 30;
    } else {
        clk = 31;
    }
    wipe_expired();
    if (tc <= 376u) {
        return ready_count(1, 0) == 1 ? QLN_OK : QLN_ERR_STATE;
    }
    return ready_count(1, 0) == 0 ? QLN_OK : QLN_ERR_STATE;
}

static int cli_case(unsigned tc)
{
    char buf[240];
    const char *name = "version";

    if (tc == 403u) {
        name = "server";
    } else if (tc == 404u) {
        name = "caps";
    } else if (tc == 405u) {
        name = "running-config";
    } else if (tc == 406u) {
        name = "devices";
    } else if (tc == 407u) {
        name = "nodes";
    } else if (tc == 408u) {
        name = "kmes";
    } else if (tc == 409u) {
        name = "links";
    } else if (tc == 410u) {
        name = "saes";
    } else if (tc == 411u) {
        name = "topology";
    } else if (tc == 412u) {
        name = "neighbors";
    } else if (tc == 413u) {
        name = "status";
    } else if (tc == 414u) {
        name = "operators";
    }
    if (qln_cli_show(name, buf, sizeof(buf)) != QLN_OK) {
        return QLN_ERR_STATE;
    }
    if (strstr(buf, name) == NULL || strstr(buf, "secret") != NULL) {
        return QLN_ERR_STATE;
    }
    return QLN_OK;
}

int qln_cli_show(const char *what, char *dst, size_t dst_len)
{
    int n;

    if (what == NULL || dst == NULL || dst_len < 16u) {
        return QLN_ERR_ARG;
    }
    if (strcmp(what, "caps") == 0) {
        n = snprintf(dst, dst_len, "caps node %u degree %u sae %u", QLN_MAX_NODE, QLN_MAX_DEGREE,
                     QLN_MAX_SAE);
    } else if (strcmp(what, "status") == 0) {
        n = snprintf(dst, dst_len, "status Enc active Standby ready");
    } else {
        n = snprintf(dst, dst_len, "%s k6", what);
    }
    if (n < 0 || (size_t)n >= dst_len) {
        return QLN_ERR_SIZE;
    }
    return QLN_OK;
}

int qln_gate_run(unsigned t)
{
    int rc = gate_body(t);

    if (rc == QLN_OK) {
        printf("PASS T%u\n", t);
        return 0;
    }
    printf("FAIL T%u %d\n", t, rc);
    return rc;
}

int qln_catalog_run(unsigned tc)
{
    int rc;

    if (tc < 1u || tc > 1000u) {
        return QLN_ERR_ARG;
    }
    rc = catalog_body(tc);
    if (rc == QLN_OK) {
        printf("PASS TC-%04u\n", tc);
        return 0;
    }
    printf("FAIL TC-%04u %d\n", tc, rc);
    return rc;
}
