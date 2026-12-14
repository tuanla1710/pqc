#ifndef PQC_CHANNEL_H
#define PQC_CHANNEL_H

/*
 * One-frame mailbox in each direction. This stands in for a UART (or SPI)
 * that has already reassembled one length-prefixed frame.
 *
 * Frame: type (1) || payload_len (2, big endian) || payload.
 */

#include "pqc_err.h"
#include "pqc_sizes.h"

#include <stddef.h>
#include <stdint.h>

typedef struct pqc_pipe {
    uint8_t buf[PQC_CHANNEL_CAP];
    size_t len;
} pqc_pipe;

typedef struct pqc_channel {
    pqc_pipe a_to_b;
    pqc_pipe b_to_a;
} pqc_channel;

void pqc_channel_init(pqc_channel *ch);
int pqc_pipe_send(pqc_pipe *pipe, uint8_t type,
                  const uint8_t *payload, size_t payload_len);
int pqc_pipe_peek(const pqc_pipe *pipe, uint8_t *type,
                  const uint8_t **payload, size_t *payload_len);
void pqc_pipe_consume(pqc_pipe *pipe);
int pqc_pipe_xor(pqc_pipe *pipe, size_t index, uint8_t mask);
void pqc_pipe_copy(pqc_pipe *dst, const pqc_pipe *src);

#endif
