#ifndef PQC_ERR_H
#define PQC_ERR_H

enum pqc_status {
    PQC_OK = 0,
    PQC_ERR_ARG = 1,
    PQC_ERR_NOMEM = 2,
    PQC_ERR_CRYPTO = 3,
    PQC_ERR_SIZE = 4,
    PQC_ERR_VERIFY = 5,
    PQC_ERR_TAG = 6,
    PQC_ERR_STATE = 7,
    PQC_ERR_CHANNEL = 8,
    PQC_ERR_REPLAY = 9,
    PQC_ERR_RANDOM = 10,
    PQC_ERR_PROTO = 11,
    PQC_ERR_TIMEOUT = 12
};

#endif
