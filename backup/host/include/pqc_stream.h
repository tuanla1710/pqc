#ifndef PQC_STREAM_H
#define PQC_STREAM_H

/*
 * Byte-stream framing in front of the one-frame mailbox.
 *
 * On the wire: start marker || type || payload_len (2, big endian) || payload.
 * The bytes after the marker are exactly one pqc_pipe frame.
 * A receiver that does not see a whole frame within the timeout returns
 * PQC_ERR_TIMEOUT and leaves the pipe empty.
 */

#include "pqc_channel.h"

#define PQC_STREAM_MARK 0xA5u
#define PQC_IO_TIMEOUT_MS 800

int pqc_stream_send(int fd, const pqc_pipe *pipe);
int pqc_stream_recv(int fd, pqc_pipe *pipe, int timeout_ms);

#endif
