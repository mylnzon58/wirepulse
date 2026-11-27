#define _GNU_SOURCE
#include "worker.h"
#include "../domain/wg_profile.h"
#include "../infrastructure/wg_netlink.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/prctl.h>
#include <unistd.h>

static volatile sig_atomic_t g_worker_stop = 0;

static void on_worker_signal(int sig) {
    (void)sig;
    g_worker_stop = 1;
}

static void install_signal_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_worker_signal;
    sigemptyset(&sa.sa_mask);
    /* Explicitly NO SA_RESTART so SIGTERM/SIGINT immediately unblocks fgets(stdin) */
    sa.sa_flags = 0;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    struct sigaction sa_ign;
    memset(&sa_ign, 0, sizeof(sa_ign));
    sa_ign.sa_handler = SIG_IGN;
    sigemptyset(&sa_ign.sa_mask);
    sigaction(SIGPIPE, &sa_ign, NULL);
}

/*
 * Authoritative server-side double validation (OWASP):
 * Format: CONNECT|ROTATE <priv_b64> <pub_b64> <psk_or_-> <local_ip> <ep_ip> <ep_port> <dns1> <dns2_or_-> <mtu> <ka> <ks_0_1>
 */
static int parse_and_validate_spec(const char *args, wg_tunnel_spec_t *spec, char *errbuf, size_t errlen) {
    memset(spec, 0, sizeof(*spec));
    char priv_b64[64] = {0}, pub_b64[64] = {0}, psk_b64[64] = {0};
    char local_ip[32] = {0}, ep_ip[64] = {0}, dns1[32] = {0}, dns2[32] = {0};
    unsigned ep_port = 0, mtu = 0, ka = 0, ks = 0;
    int rc = -1;

    if (sscanf(args, "%63s %63s %63s %31s %63s %u %31s %31s %u %u %u",
               priv_b64, pub_b64, psk_b64, local_ip, ep_ip, &ep_port,
               dns1, dns2, &mtu, &ka, &ks) != 11) {
        snprintf(errbuf, errlen, "Contrato IPC mal formado");
        goto cleanup;
    }

    if (wg_b64_decode_key32(priv_b64, spec->privkey) < 0 ||
        wg_b64_decode_key32(pub_b64, spec->peer_pubkey) < 0) {
        snprintf(errbuf, errlen, "Claves WireGuard base64 inválidas");
        goto cleanup;
    }

    if (strcmp(psk_b64, "-") != 0) {
        if (wg_b64_decode_key32(psk_b64, spec->preshared_key) < 0) {
            snprintf(errbuf, errlen, "PresharedKey inválida");
            goto cleanup;
        }
        spec->has_psk = 1;
    }

    if (!wg_valid_ipv4(local_ip) || !wg_valid_ipv4(ep_ip) || !wg_valid_ipv4(dns1)) {
        snprintf(errbuf, errlen, "Direcciones IPv4 inválidas");
        goto cleanup;
    }
    if (strcmp(dns2, "-") != 0 && !wg_valid_ipv4(dns2)) {
        snprintf(errbuf, errlen, "DNS secundario inválido");
        goto cleanup;
    }
    if (ep_port < 1 || ep_port > 65535 || !wg_valid_mtu(mtu) || ka > 300 || ks > 1) {
        snprintf(errbuf, errlen, "Parámetros fuera de rango seguro");
        goto cleanup;
    }

    snprintf(spec->local_ipv4, sizeof(spec->local_ipv4), "%s", local_ip);
    snprintf(spec->endpoint_ip, sizeof(spec->endpoint_ip), "%s", ep_ip);
    spec->endpoint_port = (uint16_t)ep_port;
    snprintf(spec->dns1, sizeof(spec->dns1), "%s", dns1);
    if (strcmp(dns2, "-") != 0) {
        snprintf(spec->dns2, sizeof(spec->dns2), "%s", dns2);
    }
    spec->mtu = mtu;
    spec->keepalive = (uint16_t)(ka > 0 ? ka : 25);
    spec->killswitch = (int)ks;
    rc = 0;

cleanup:
    explicit_bzero(priv_b64, sizeof(priv_b64));
    explicit_bzero(psk_b64, sizeof(psk_b64));
    if (rc < 0) explicit_bzero(spec, sizeof(*spec));
    return rc;
}

int run_privileged_worker(void) {
    if (geteuid() != 0) {
        fprintf(stderr, "ERR Se requieren permisos de root para --worker\n");
        return 1;
    }

    /* Parent controller spawns us from its persistent actor thread (lives until exit) */
    prctl(PR_SET_PDEATHSIG, SIGTERM);
    install_signal_handlers();

    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("READY\n");

    char line[768];
    while (!g_worker_stop) {
        if (!fgets(line, sizeof(line), stdin)) {
            if (errno == EINTR && !g_worker_stop) continue;
            break; /* EOF or SIGTERM interrupted read */
        }
        line[strcspn(line, "\r\n")] = '\0';

        if (strncmp(line, "CONNECT ", 8) == 0 || strncmp(line, "ROTATE ", 7) == 0) {
            int is_rotate = (line[0] == 'R');
            wg_tunnel_spec_t spec;
            char err[256] = {0};
            int valid = parse_and_validate_spec(is_rotate ? line + 7 : line + 8, &spec, err, sizeof(err));
            explicit_bzero(line, sizeof(line));
            if (valid < 0) {
                printf("ERR %s\n", err);
                continue;
            }
            int rc = is_rotate
                ? wg_vpn_rotate(&spec, err, sizeof(err))
                : wg_vpn_connect(&spec, err, sizeof(err));
            explicit_bzero(&spec, sizeof(spec));
            if (rc == 0) printf("OK\n");
            else         printf("ERR %s\n", err[0] ? err : "Fallo Netlink");

        } else if (strncmp(line, "KILLSWITCH ", 11) == 0) {
            /* Fail-closed strict validation: accept ONLY exact "0" or "1" */
            const char *val = line + 11;
            int enable = -1;
            if (strcmp(val, "1") == 0)      enable = 1;
            else if (strcmp(val, "0") == 0) enable = 0;

            if (enable < 0) {
                printf("ERR Valor de KILLSWITCH inválido (use 0 o 1)\n");
                continue;
            }
            char err[256] = {0};
            if (wg_vpn_set_killswitch(enable, err, sizeof(err)) == 0) printf("OK\n");
            else                                                      printf("ERR %s\n", err);

        } else if (strcmp(line, "DISCONNECT") == 0) {
            char err[256] = {0};
            if (wg_vpn_disconnect(err, sizeof(err)) == 0) printf("OK\n");
            else                                          printf("ERR %s\n", err);

        } else if (strcmp(line, "STATS") == 0) {
            wg_stats_t st;
            wg_vpn_get_stats(&st);
            printf("OK %d %d %llu %llu %lld %s %u\n",
                   st.up,
                   st.killswitch_active,
                   (unsigned long long)st.rx_bytes,
                   (unsigned long long)st.tx_bytes,
                   (long long)st.last_handshake_sec,
                   st.endpoint_ip[0] ? st.endpoint_ip : "-",
                   (unsigned)st.endpoint_port);

        } else if (strcmp(line, "QUIT") == 0) {
            break;
        } else {
            printf("ERR Comando desconocido\n");
        }
        explicit_bzero(line, sizeof(line));
    }

    explicit_bzero(line, sizeof(line));
    char dummy[128];
    wg_vpn_disconnect(dummy, sizeof(dummy));
    return 0;
}
