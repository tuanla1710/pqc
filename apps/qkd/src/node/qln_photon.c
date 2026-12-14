/* SPDX-License-Identifier: MIT */
#include "qln.h"

static uint8_t qln_photon_raw[QLN_PHOTON_COUNT];

int qln_photon_init(void)
{
    size_t i;

    for (i = 0; i < sizeof(qln_photon_raw); i++) {
        qln_photon_raw[i] = 0;
    }
    return QLN_ERR_PHASE;
}
