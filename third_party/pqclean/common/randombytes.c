#include "randombytes.h"

#include <stdlib.h>

/*
 * Schemes call this and ignore a short return. One hook, pqc_random,
 * feeds both that path and the protocol. A failure aborts so a partial
 * seed cannot become a key. This file does not allocate.
 */
extern int pqc_random(uint8_t *buf, size_t len);

int randombytes(uint8_t *output, size_t n)
{
    if (n == 0) {
        return 0;
    }
    if (output == NULL || pqc_random(output, n) != 0) {
        abort();
    }
    return 0;
}
