/* SPDX-License-Identifier: MIT */
#include "qln.h"

extern "C" int qln_kme_init(void)
{
    return QLN_OK;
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
    return qln_serve_main("kme", argc, argv);
}
#endif
