/* SPDX-License-Identifier: MIT */
#include "qln.h"

#include <cstdio>
#include <cstring>
#include <libgen.h>
#include <unistd.h>

static int run_gate(void)
{
    unsigned t;

    for (t = 1u; t <= 42u; t++) {
        if (qln_gate_run(t) != 0) {
            return 1;
        }
    }
    return 0;
}

static int run_catalog(void)
{
    unsigned tc;

    for (tc = 1u; tc <= 1000u; tc++) {
        if (qln_catalog_run(tc) != 0) {
            return 1;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    unsigned tc = 0;

    if (argc == 2 && argv[1] != NULL && std::strcmp(argv[1], "--version") == 0) {
        std::printf("qkd_example %s\n", qln_version());
        return 0;
    }
    if (argc == 1) {
        return run_gate();
    }
    if (argc == 2 && std::strcmp(argv[1], "catalog") == 0) {
        return run_catalog();
    }
    if (argc == 3 && std::strcmp(argv[1], "tc") == 0 && std::sscanf(argv[2], "%u", &tc) == 1) {
        return qln_catalog_run(tc) == 0 ? 0 : 1;
    }
    if (argc == 2 && std::strcmp(argv[1], "bridge") == 0) {
        return qln_bridge_run() == 0 ? 0 : 1;
    }
    if (argc == 2 && (std::strcmp(argv[1], "live") == 0 || std::strcmp(argv[1], "site") == 0)) {
        char exe[512];
        ssize_t n = ::readlink("/proc/self/exe", exe, sizeof(exe) - 1u);

        if (n <= 0) {
            return 2;
        }
        exe[n] = '\0';
        if (std::strcmp(argv[1], "site") == 0) {
            return qln_site_run(::dirname(exe)) == 0 ? 0 : 1;
        }
        return qln_live_run(::dirname(exe)) == 0 ? 0 : 1;
    }
    std::fprintf(stderr, "usage: qkd_example [--version | catalog | tc NNNN | live | site | bridge]\n");
    return 2;
}
