/* SPDX-License-Identifier: MIT */
#include "qln.h"

extern "C" int qln_kme_init(void)
{
    return QLN_ERR_PHASE;
}

#if defined(QLN_IMAGE_MAIN)
#include <cstdio>
#include <cstring>

int main(int argc, char **argv)
{
    if (argc == 2 && argv != NULL && argv[1] != NULL && std::strcmp(argv[1], "--version") == 0) {
        std::printf("kme %s\n", qln_version());
        return 0;
    }
    std::fprintf(stderr, "kme: a management address is required\n");
    return 2;
}
#endif
