/* SPDX-License-Identifier: MIT */
#include "qln.h"

extern "C" int qln_qkms_init(void)
{
    return QLN_OK;
}

#if defined(QLN_IMAGE_MAIN)
#include <cstdio>
#include <cstring>

int main(int argc, char **argv)
{
    char shown[240];

    if (argc == 2 && argv != NULL && argv[1] != NULL && std::strcmp(argv[1], "--version") == 0) {
        std::printf("qkms %s\n", qln_version());
        return 0;
    }
    if (argc == 3 && argv[1] != NULL && argv[2] != NULL && std::strcmp(argv[1], "show") == 0) {
        if (qln_cli_show(argv[2], shown, sizeof(shown)) != QLN_OK) {
            return 2;
        }
        std::printf("%s\n", shown);
        return 0;
    }
    return qln_serve_main("qkms", argc, argv);
}
#endif
