#ifndef PQC_NET_H
#define PQC_NET_H

/*
 * Loopback TCP helpers. The port is host byte order.
 * listen with *port == 0 asks the kernel for an ephemeral port
 * and writes the chosen port back.
 */

#include "pqc_err.h"

#include <stddef.h>
#include <stdint.h>

int pqc_net_listen(int *fd, int *port);
int pqc_net_accept(int listen_fd, int timeout_ms, int *conn);
int pqc_net_connect(int port, int *fd);
int pqc_net_write_all(int fd, const uint8_t *buf, size_t len);

#endif
