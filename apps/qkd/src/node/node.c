/* SPDX-License-Identifier: MIT */
#include "qln.h"

#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc == 2 && argv != NULL && argv[1] != NULL && strcmp(argv[1], "--version") == 0) {
        printf("node %s\n", qln_version());
        return 0;
    }
    return qln_serve_main("node", argc, argv);
}
