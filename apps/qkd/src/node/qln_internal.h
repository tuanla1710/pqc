/* SPDX-License-Identifier: MIT */
#ifndef QLN_INTERNAL_H
#define QLN_INTERNAL_H

#include "qln.h"

#include "pqc_sizes.h"

typedef struct qln_sha384_ctx {
    uint64_t h[8];
    uint64_t nbits;
    uint8_t buf[128];
    unsigned n;
} qln_sha384_ctx;

void qln_sha384_init(qln_sha384_ctx *c);
void qln_sha384_update(qln_sha384_ctx *c, const uint8_t *p, size_t n);
void qln_sha384_final(qln_sha384_ctx *c, uint8_t out[48]);
void qln_sha384_clone_final(const qln_sha384_ctx *c, uint8_t out[48]);
int qln_hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                     uint8_t out[48]);
int qln_hkdf_expand(const uint8_t prk[48], const uint8_t *info, size_t info_len, uint8_t *out,
                    size_t out_len);
void qln_hmac_sha384(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
                     uint8_t out[48]);

const char *qln_io_error(void);
void qln_io_fail(const char *what);

typedef int (*qln_tls_admit_fn)(const qln_id *peer, const uint8_t pub[PQC_DSA_PUB_LEN], void *arg);

typedef struct qln_tls_cfg {
    const uint8_t *sk;
    const uint8_t *pk;
    qln_id self_id;
    qln_tls_admit_fn admit;
    void *admit_arg;
} qln_tls_cfg;

typedef struct qln_tls qln_tls;

int qln_tls_selftest(void);
int qln_tls_accept(int fd, const qln_tls_cfg *cfg, qln_tls **out);
int qln_tls_connect(int fd, const qln_tls_cfg *cfg, qln_tls **out);
int qln_tls_read(qln_tls *t, uint8_t *buf, size_t cap, size_t *n);
int qln_tls_write(qln_tls *t, const uint8_t *buf, size_t n);
void qln_tls_close(qln_tls *t);
const qln_id *qln_tls_peer(const qln_tls *t);
int qln_tls_legacy_rejected(const char *host, int port);
int qln_tls_local_cert(const uint8_t *sk, size_t sk_len, const uint8_t pk[PQC_DSA_PUB_LEN], const char *subject,
                       uint8_t *out, size_t cap, size_t *out_len);
void qln_photon_set_seed(const uint8_t seed[32]);
int qln_party_a_open(uint8_t photons[QLN_PHOTON_COUNT]);
int qln_party_b_open(const uint8_t photons[QLN_PHOTON_COUNT]);
int qln_party_bases(uint8_t out[256]);
int qln_party_peer_bases(const uint8_t in[256], int *reason);
int qln_party_sample(uint8_t out[16]);
int qln_party_peer_sample(const uint8_t in[16], int *reason);
int qln_party_seed_a(uint8_t seed[16]);
int qln_party_seed_b(const uint8_t seed[16]);
int qln_party_span(int *pass, int *block, int *from, int *to);
int qln_party_parity(int from, int to);
void qln_party_advance(int mine, int peer, int from, int to);
int qln_party_finish_a(uint8_t pa[32], uint8_t kid[16], uint8_t sum[2], uint8_t key[32], int *reason);
int qln_party_finish_b(const uint8_t pa[32], const uint8_t kid[16], const uint8_t sum[2], uint8_t key[32], int *reason);
int qln_site_run(const char *bin_dir);
int qln_bridge_run(void);
const char *qln_console_html(void);
int qln_op_cli(const char *line, char *out, size_t cap, char *prompt, size_t prompt_cap);
int qln_op_show(const char *what, const char *arg, char *dst, size_t cap);
int qln_op_switch(int sec);
int qln_op_device(const char *id, const char *host, int port);
int qln_op_node(const char *dev, const char *node, const char *kme);
int qln_op_member(const char *kme, const char *node, const char *host, int port);
int qln_op_link_nodes(const char *name, const char *node_a, const char *node_b);
int qln_op_drop(const char *kind, const char *id);
int qln_op_ping(const char *host);
int qln_op_inventory(char *dst, size_t cap);
int qln_op_reload(void);
int qln_op_headers(int on);

#endif
