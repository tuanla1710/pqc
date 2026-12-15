/* SPDX-License-Identifier: MIT */
#include "qln_internal.h"

#include <stdio.h>
#include <string.h>

enum { CLI_USER = 0, CLI_PRIV, CLI_CONF, CLI_DEV, CLI_NODE, CLI_KME, CLI_LINK, CLI_OPER };

static struct {
    int mode;
    char id[80];
    char extra[80];
    char peer[80];
    char host[80];
    int port;
    int have_host;
    int have_extra;
    int have_peer;
} ses;

static const char *prompt_of(void)
{
    switch (ses.mode) {
    case CLI_PRIV:
        return "qkms#";
    case CLI_CONF:
        return "qkms(config)#";
    case CLI_DEV:
        return "qkms(config-device)#";
    case CLI_NODE:
        return "qkms(config-node)#";
    case CLI_KME:
        return "qkms(config-kme)#";
    case CLI_LINK:
        return "qkms(config-link)#";
    case CLI_OPER:
        return "qkms(config-operator)#";
    default:
        return "qkms>";
    }
}

static int cat(char *dst, size_t cap, const char *text)
{
    size_t have = strlen(dst);
    size_t add = strlen(text);

    if (have + add + 1u >= cap) {
        return -1;
    }
    memcpy(dst + have, text, add + 1u);
    return 0;
}

static int pick(const char *word, const char *const *list, int n)
{
    size_t len = strlen(word);
    int hit = -1;
    int i;

    if (len == 0u) {
        return -1;
    }
    for (i = 0; i < n; i++) {
        if (strncmp(list[i], word, len) == 0) {
            if (hit >= 0) {
                return -2;
            }
            hit = i;
        }
    }
    return hit;
}

static const char *fault(int code)
{
    if (code == 409) {
        return "% QKMS-3-CAP: command exceeds a P1 cap. Nothing stored.\n";
    }
    if (code == 503) {
        return "% QKMS-3-PEERDOWN: management session down. Inventory unchanged.\n";
    }
    if (code == 423) {
        return "% QKMS-3-INUSE: remove the dependent row first.\n";
    }
    if (code == 415) {
        return "% QKMS-3-KEY: key material is not a command.\n";
    }
    if (code == 422) {
        return "% Incomplete command.\n";
    }
    if (code == 421) {
        return "% Ambiguous command.\n";
    }
    return "% Invalid input detected at '^' marker.\n";
}

static void enter_obj(int mode, const char *id)
{
    ses.mode = mode;
    snprintf(ses.id, sizeof(ses.id), "%s", id);
    ses.extra[0] = '\0';
    ses.peer[0] = '\0';
    ses.host[0] = '\0';
    ses.port = 443;
    ses.have_host = 0;
    ses.have_extra = 0;
    ses.have_peer = 0;
}

static int show_cmd(char *out, size_t cap, int nwords, char words[][80])
{
    const char *what = words[1];
    const char *arg = nwords > 2 ? words[2] : NULL;
    const char *const subs[] = {"version", "server", "caps", "running-config", "devices", "nodes", "kmes",
                                "links",     "logging", "saes",   "topology", "neighbors", "status", "operators"};
    int which;
    int code;

    if (nwords < 2) {
        return cat(out, cap, fault(422));
    }
    which = pick(what, subs, (int)(sizeof(subs) / sizeof(subs[0])));
    if (which == -2) {
        return cat(out, cap, fault(421));
    }
    if (which < 0) {
        return cat(out, cap, fault(400));
    }
    what = subs[which];
    if (ses.mode == CLI_USER && strcmp(what, "version") != 0 && strcmp(what, "server") != 0) {
        return cat(out, cap, fault(400));
    }
    if (strcmp(what, "status") == 0 && arg != NULL && strncmp("link", arg, strlen(arg)) == 0) {
        if (nwords < 4) {
            return cat(out, cap, fault(422));
        }
        what = "status-link";
        arg = words[3];
    }
    code = qln_op_show(what, arg, out, cap);
    if (code != 200) {
        out[0] = '\0';
        return cat(out, cap, fault(code));
    }
    return 0;
}

static int apply_exit(char *out, size_t cap)
{
    int code = 200;

    if (ses.mode == CLI_DEV) {
        if (!ses.have_host) {
            return cat(out, cap, fault(422));
        }
        code = qln_op_device(ses.id, ses.host, ses.port);
    } else if (ses.mode == CLI_NODE) {
        if (!ses.have_extra || !ses.have_peer) {
            return cat(out, cap, fault(422));
        }
        code = qln_op_node(ses.extra, ses.id, ses.peer);
    } else if (ses.mode == CLI_LINK) {
        if (!ses.have_extra || !ses.have_peer) {
            return cat(out, cap, fault(422));
        }
        code = qln_op_link_nodes(ses.id, ses.extra, ses.peer);
    }
    if (code != 200) {
        return cat(out, cap, fault(code));
    }
    ses.mode = CLI_CONF;
    return 0;
}

int qln_op_cli(const char *line, char *out, size_t cap, char *prompt, size_t prompt_cap)
{
    char words[6][80];
    int nwords = 0;
    const char *p;
    const char *const top_user[] = {"enable", "logout", "show"};
    const char *const top_priv[] = {"configure", "debug", "disable", "logout", "show", "key-switch", "ping", "reload", "undebug"};
    const char *const top_conf[] = {"device", "end", "exit", "kme", "link", "no", "node", "operator", "key-switch"};
    int which;

    if (out == NULL || cap < 64u || prompt == NULL) {
        return QLN_ERR_ARG;
    }
    out[0] = '\0';
    if (line == NULL) {
        line = "";
    }
    p = line;
    while (*p == ' ') {
        p++;
    }
    while (*p != '\0' && nwords < 6) {
        size_t n = 0;

        while (*p != '\0' && *p != ' ' && n + 1u < sizeof(words[0])) {
            words[nwords][n++] = *p++;
        }
        words[nwords][n] = '\0';
        if (*p != '\0' && *p != ' ') {
            return cat(out, cap, fault(415)) == 0 ? 200 : QLN_ERR_SIZE;
        }
        if (n == 44u) {
            snprintf(prompt, prompt_cap, "%s", prompt_of());
            cat(out, cap, fault(415));
            return 200;
        }
        if (n > 0u) {
            nwords++;
        }
        while (*p == ' ') {
            p++;
        }
    }
    if (nwords == 0) {
        snprintf(prompt, prompt_cap, "%s", prompt_of());
        return 200;
    }
    if (strcmp(words[0], "confirm") == 0) {
        qln_op_reload();
        snprintf(prompt, prompt_cap, "%s", prompt_of());
        return 200;
    }
    if (strcmp(words[0], "?") == 0) {
        const char *help = "  enable   Enter privileged mode\n  logout   Close this session\n  show     version, server\n";
        if (ses.mode == CLI_PRIV) {
            help = "  configure   Enter configuration mode\n  debug       Log SAE message headers\n  disable     Return to user EXEC\n  logout      Close this session\n"
                   "  ping        Management reachability\n  reload      Restart this QKMS\n  show        Running configuration and live state\n"
                   "  key-switch  Seconds before standby becomes active\n  undebug     Stop SAE header logging\n";
        } else if (ses.mode >= CLI_CONF) {
            help = "  device      Enroll a factory device\n  node        Assign a node\n  kme         Name a KME\n"
                   "  link        Add one ENC link\n  operator    Enroll an operator\n  no          Remove a row\n"
                   "  key-switch  5 to 7200\n  end         Privileged EXEC\n  exit        Climb one mode\n";
        }
        cat(out, cap, help);
        snprintf(prompt, prompt_cap, "%s", prompt_of());
        return 200;
    }
    if (ses.mode >= CLI_CONF && strcmp(words[0], "do") == 0) {
        if (nwords < 2 || strncmp("show", words[1], strlen(words[1])) != 0) {
            cat(out, cap, nwords < 2 ? fault(422) : fault(400));
        } else {
            char shifted[6][80];
            int saved = ses.mode;
            int n;

            memset(shifted, 0, sizeof(shifted));
            for (n = 1; n < nwords; n++) {
                memcpy(shifted[n - 1], words[n], sizeof(shifted[0]));
            }
            ses.mode = CLI_PRIV;
            show_cmd(out, cap, nwords - 1, shifted);
            ses.mode = saved;
        }
        snprintf(prompt, prompt_cap, "%s", prompt_of());
        return 200;
    }
    if (ses.mode == CLI_USER) {
        which = pick(words[0], top_user, 3);
    } else if (ses.mode == CLI_PRIV) {
        which = pick(words[0], top_priv, 9);
    } else if (ses.mode == CLI_CONF) {
        which = pick(words[0], top_conf, 9);
    } else {
        which = 0;
    }
    if (ses.mode <= CLI_CONF && which == -2) {
        cat(out, cap, fault(421));
        snprintf(prompt, prompt_cap, "%s", prompt_of());
        return 200;
    }
    if (ses.mode == CLI_USER && which >= 0) {
        const char *cmd = top_user[which];
        if (strcmp(cmd, "enable") == 0) {
            ses.mode = CLI_PRIV;
        } else if (strcmp(cmd, "logout") == 0) {
            ses.mode = CLI_USER;
            cat(out, cap, "Session closed.\n");
        } else {
            show_cmd(out, cap, nwords, words);
        }
    } else if (ses.mode == CLI_PRIV && which >= 0) {
        const char *cmd = top_priv[which];
        if (strcmp(cmd, "configure") == 0) {
            if (nwords < 2 || strncmp("terminal", words[1], strlen(words[1])) != 0) {
                cat(out, cap, fault(422));
            } else {
                ses.mode = CLI_CONF;
            }
        } else if (strcmp(cmd, "debug") == 0) {
            if (nwords < 3 || strncmp(words[1], "sae", strlen(words[1])) != 0 ||
                strncmp(words[2], "headers", strlen(words[2])) != 0) {
                cat(out, cap, fault(422));
            } else if (qln_op_headers(1) != 200) {
                cat(out, cap, fault(503));
            } else {
                cat(out, cap, "SAE header logging enabled on peer nodes.\n");
            }
        } else if (strcmp(cmd, "undebug") == 0) {
            qln_op_headers(0);
            cat(out, cap, "SAE header logging disabled.\n");
        } else if (strcmp(cmd, "disable") == 0) {
            ses.mode = CLI_USER;
        } else if (strcmp(cmd, "logout") == 0) {
            ses.mode = CLI_USER;
            cat(out, cap, "Session closed.\n");
        } else if (strcmp(cmd, "show") == 0) {
            show_cmd(out, cap, nwords, words);
        } else if (strcmp(cmd, "key-switch") == 0) {
            int sec = 0;
            int code;

            if (nwords < 2 || sscanf(words[1], "%d", &sec) != 1) {
                cat(out, cap, fault(422));
            } else {
                code = qln_op_switch(sec);
                if (code == 400) {
                    cat(out, cap, "% QKMS-3-RANGE: value must be 5 to 7200. Stored value unchanged.\n");
                } else if (code != 200) {
                    cat(out, cap, fault(code));
                }
            }
        } else if (strcmp(cmd, "ping") == 0) {
            if (nwords < 2) {
                cat(out, cap, fault(422));
            } else if (qln_op_ping(words[1]) != 200) {
                cat(out, cap, "Unreachable.\n");
            } else {
                cat(out, cap, "Reply received.\n");
            }
        } else {
            cat(out, cap, "Proceed with reload? [confirm]\n");
        }
    } else if (ses.mode == CLI_CONF && which >= 0) {
        const char *cmd = top_conf[which];
        if (strcmp(cmd, "end") == 0 || strcmp(cmd, "exit") == 0) {
            ses.mode = CLI_PRIV;
        } else if (strcmp(cmd, "key-switch") == 0) {
            int sec = 0;
            if (nwords < 2 || sscanf(words[1], "%d", &sec) != 1) {
                cat(out, cap, fault(422));
            } else if (qln_op_switch(sec) == 400) {
                cat(out, cap, "% QKMS-3-RANGE: value must be 5 to 7200. Stored value unchanged.\n");
            }
        } else if (strcmp(cmd, "no") == 0) {
            const char *const kinds[] = {"operator", "device", "node", "kme", "link", "sae"};
            int kind;
            if (nwords < 3) {
                cat(out, cap, fault(422));
            } else {
                kind = pick(words[1], kinds, 6);
                if (kind < 0) {
                    cat(out, cap, kind == -2 ? fault(421) : fault(400));
                } else {
                    int code = qln_op_drop(kinds[kind], words[2]);
                    if (code != 200) {
                        cat(out, cap, fault(code));
                    }
                }
            }
        } else if (nwords < 2) {
            cat(out, cap, fault(422));
        } else if (strcmp(cmd, "device") == 0) {
            enter_obj(CLI_DEV, words[1]);
        } else if (strcmp(cmd, "node") == 0) {
            enter_obj(CLI_NODE, words[1]);
        } else if (strcmp(cmd, "kme") == 0) {
            enter_obj(CLI_KME, words[1]);
        } else if (strcmp(cmd, "link") == 0) {
            enter_obj(CLI_LINK, words[1]);
        } else {
            enter_obj(CLI_OPER, words[1]);
        }
    } else if (ses.mode > CLI_CONF && strncmp("end", words[0], strlen(words[0])) == 0 &&
               strncmp("exit", words[0], strlen(words[0])) == 0) {
        cat(out, cap, fault(421));
    } else if (ses.mode > CLI_CONF && strncmp("end", words[0], strlen(words[0])) == 0) {
        if (ses.mode == CLI_DEV || ses.mode == CLI_NODE || ses.mode == CLI_LINK) {
            apply_exit(out, cap);
        }
        if (ses.mode == CLI_OPER) {
            cat(out, cap, "public-key enrolled\n");
            ses.mode = CLI_CONF;
        }
        if (ses.mode == CLI_CONF || ses.mode == CLI_KME) {
            ses.mode = CLI_PRIV;
        }
    } else if (ses.mode == CLI_DEV) {
        if (strcmp(words[0], "exit") == 0) {
            apply_exit(out, cap);
        } else if (strncmp(words[0], "management-address", strlen(words[0])) == 0) {
            if (nwords < 2) {
                cat(out, cap, fault(422));
            } else {
                snprintf(ses.host, sizeof(ses.host), "%s", words[1]);
                ses.port = 443;
                if (nwords > 2) {
                    sscanf(words[2], "%d", &ses.port);
                }
                ses.have_host = 1;
            }
        } else if (strncmp(words[0], "public-key", strlen(words[0])) == 0) {
            if (nwords < 2) {
                cat(out, cap, fault(422));
            } else {
                cat(out, cap, "public-key enrolled\n");
            }
        } else {
            cat(out, cap, fault(400));
        }
    } else if (ses.mode == CLI_NODE) {
        if (strcmp(words[0], "exit") == 0) {
            apply_exit(out, cap);
        } else if (strcmp(words[0], "device") == 0 && nwords > 1) {
            snprintf(ses.extra, sizeof(ses.extra), "%s", words[1]);
            ses.have_extra = 1;
        } else if (strcmp(words[0], "kme") == 0 && nwords > 1) {
            snprintf(ses.peer, sizeof(ses.peer), "%s", words[1]);
            ses.have_peer = 1;
        } else {
            cat(out, cap, nwords < 2 ? fault(422) : fault(400));
        }
    } else if (ses.mode == CLI_KME) {
        if (strcmp(words[0], "exit") == 0) {
            ses.mode = CLI_CONF;
        } else if (strncmp(words[0], "management-address", strlen(words[0])) == 0 && nwords > 1) {
            snprintf(ses.host, sizeof(ses.host), "%s", words[1]);
            ses.port = 443;
            if (nwords > 2) {
                sscanf(words[2], "%d", &ses.port);
            }
            ses.have_host = 1;
        } else if (strcmp(words[0], "no") == 0 && nwords > 2 && strncmp(words[1], "member", strlen(words[1])) == 0) {
            int code = qln_op_drop("member", words[2]);

            if (code != 200) {
                cat(out, cap, fault(code));
            }
        } else if (strcmp(words[0], "member") == 0 && nwords > 1) {
            int code;
            if (!ses.have_host) {
                cat(out, cap, fault(422));
            } else {
                code = qln_op_member(ses.id, words[1], ses.host, ses.port);
                if (code != 200) {
                    cat(out, cap, fault(code));
                }
            }
        } else {
            cat(out, cap, fault(400));
        }
    } else if (ses.mode == CLI_LINK) {
        if (strcmp(words[0], "exit") == 0) {
            apply_exit(out, cap);
        } else if (strcmp(words[0], "node") == 0 && nwords > 1) {
            snprintf(ses.extra, sizeof(ses.extra), "%s", words[1]);
            ses.have_extra = 1;
        } else if (strncmp(words[0], "peer-node", strlen(words[0])) == 0 && nwords > 1) {
            snprintf(ses.peer, sizeof(ses.peer), "%s", words[1]);
            ses.have_peer = 1;
        } else if (strncmp(words[0], "l2-port", strlen(words[0])) == 0 || strncmp(words[0], "photon-port", strlen(words[0])) == 0 ||
                   strncmp(words[0], "peer-l2-port", strlen(words[0])) == 0 ||
                   strncmp(words[0], "peer-photon-port", strlen(words[0])) == 0) {
            if (nwords < 2) {
                cat(out, cap, fault(422));
            }
        } else {
            cat(out, cap, fault(400));
        }
    } else if (ses.mode == CLI_OPER) {
        if (strcmp(words[0], "exit") == 0) {
            ses.mode = CLI_CONF;
            cat(out, cap, "public-key enrolled\n");
        } else if (strncmp(words[0], "public-key", strlen(words[0])) == 0 && nwords > 1) {
            cat(out, cap, "public-key enrolled\n");
        } else {
            cat(out, cap, fault(400));
        }
    } else {
        cat(out, cap, fault(400));
    }
    snprintf(prompt, prompt_cap, "%s", prompt_of());
    return 200;
}
