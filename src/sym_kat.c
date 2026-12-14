#include "sym.h"

#include <stdio.h>
#include <stdlib.h>

int main(void)
{
    int rc = pqc_sym_selftest();

    if (rc != PQC_OK) {
        fprintf(stderr, "sym kat failed: %s\n",
                pqc_sym_fail_reason != NULL ? pqc_sym_fail_reason : "crypto");
        return EXIT_FAILURE;
    }
    printf("sym kat: sha256, hmac, hkdf, aes-256, aes-256-gcm ok\n");
    return EXIT_SUCCESS;
}
