#include "pqc_channel.h"

#include <string.h>

static void wipe(void *ptr, size_t len)
{
    volatile uint8_t *p = ptr;
    size_t i;

    for (i = 0; i < len; i++) {
        p[i] = 0;
    }
}

void pqc_channel_init(pqc_channel *ch)
{
    if (ch == NULL) {
        return;
    }
    wipe(ch, sizeof(*ch));
}

int pqc_pipe_send(pqc_pipe *pipe, uint8_t type,
                  const uint8_t *payload, size_t payload_len)
{
    if (pipe == NULL || (payload_len > 0 && payload == NULL)) {
        return PQC_ERR_ARG;
    }
    if (payload_len > 0xFFFFu) {
        return PQC_ERR_SIZE;
    }
    if (pipe->len != 0) {
        return PQC_ERR_CHANNEL;
    }
    if (PQC_CHANNEL_CAP < PQC_FRAME_HDR_LEN + payload_len) {
        return PQC_ERR_SIZE;
    }

    pipe->buf[0] = type;
    pipe->buf[1] = (uint8_t)(payload_len >> 8);
    pipe->buf[2] = (uint8_t)payload_len;
    if (payload_len > 0) {
        memcpy(pipe->buf + PQC_FRAME_HDR_LEN, payload, payload_len);
    }
    pipe->len = PQC_FRAME_HDR_LEN + payload_len;
    return PQC_OK;
}

int pqc_pipe_peek(const pqc_pipe *pipe, uint8_t *type,
                  const uint8_t **payload, size_t *payload_len)
{
    size_t n;

    if (pipe == NULL || type == NULL || payload == NULL || payload_len == NULL) {
        return PQC_ERR_ARG;
    }
    if (pipe->len < PQC_FRAME_HDR_LEN) {
        return PQC_ERR_CHANNEL;
    }
    n = ((size_t)pipe->buf[1] << 8) | (size_t)pipe->buf[2];
    if (pipe->len != PQC_FRAME_HDR_LEN + n) {
        return PQC_ERR_SIZE;
    }
    *type = pipe->buf[0];
    *payload = pipe->buf + PQC_FRAME_HDR_LEN;
    *payload_len = n;
    return PQC_OK;
}

void pqc_pipe_consume(pqc_pipe *pipe)
{
    if (pipe == NULL) {
        return;
    }
    wipe(pipe->buf, pipe->len);
    pipe->len = 0;
}

int pqc_pipe_xor(pqc_pipe *pipe, size_t index, uint8_t mask)
{
    if (pipe == NULL) {
        return PQC_ERR_ARG;
    }
    if (index >= pipe->len) {
        return PQC_ERR_SIZE;
    }
    pipe->buf[index] = (uint8_t)(pipe->buf[index] ^ mask);
    return PQC_OK;
}

void pqc_pipe_copy(pqc_pipe *dst, const pqc_pipe *src)
{
    if (dst == NULL || src == NULL) {
        return;
    }
    if (src->len > PQC_CHANNEL_CAP) {
        dst->len = 0;
        return;
    }
    memcpy(dst->buf, src->buf, src->len);
    if (src->len < PQC_CHANNEL_CAP) {
        wipe(dst->buf + src->len, PQC_CHANNEL_CAP - src->len);
    }
    dst->len = src->len;
}
