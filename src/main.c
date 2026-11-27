#define _GNU_SOURCE
#include "application/controller.h"
#include "application/worker.h"
#include "infrastructure/warp_api.h"
#include "infrastructure/wg_netlink.h"
#include "interface/gui.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void print_usage(const char *prog) {
    printf("WirePulse — Cliente nativo Linux Kernel WireGuard + Kill-Switch nftables\n"
           "Uso:\n"
           "  %s                           Abre la interfaz gráfica (Tema Claro / OLED)\n"
           "  sudo %s --connect            Conecta WARP con endpoint aleatorio + Kill-Switch\n"
           "  sudo %s --connect-profile X  Conecta un perfil WireGuard .conf importado\n"
           "  sudo %s --rotate             Rota endpoint/IP WARP al instante vía Netlink\n"
           "  sudo %s --disconnect         Desconecta túnel, DNS y Kill-Switch\n"
           "  %s --import <ruta.conf>      Importa un perfil WireGuard (Mullvad/IVPN/VPS)\n"
           "  %s --register                Registra una clave X25519 WARP nueva\n"
           "  %s --status                  Muestra IP pública, túnel y Kill-Switch\n",
           prog, prog, prog, prog, prog, prog, prog, prog);
}

int main(int argc, char **argv) {
    char self_exe[PATH_MAX] = {0};
    ssize_t n = readlink("/proc/self/exe", self_exe, sizeof(self_exe) - 1);
    if (n <= 0) snprintf(self_exe, sizeof(self_exe), "%s", argv[0]);

    if (argc >= 2) {
        if (strcmp(argv[1], "--worker") == 0) {
            return run_privileged_worker();
        }
        if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        }
        if (strcmp(argv[1], "--status") == 0) {
            wg_stats_t st;
            wg_vpn_get_stats(&st);
            warp_trace_t tr;
            int has_tr = (warp_fetch_trace(&tr, 5) == 0);
            printf("Interfaz %s: %s | Kill-Switch nftables: %s\n",
                   FASTWARP_IFNAME, st.up ? "ACTIVA" : "INACTIVA",
                   st.killswitch_active ? "ACTIVO" : "INACTIVO");
            if (st.up) {
                printf("Endpoint: %s:%u | RX: %llu B | TX: %llu B\n",
                       st.endpoint_ip[0] ? st.endpoint_ip : "-", (unsigned)st.endpoint_port,
                       (unsigned long long)st.rx_bytes, (unsigned long long)st.tx_bytes);
            }
            if (has_tr) {
                printf("IP Pública: %s | WARP: %s | Nodo: %s | País: %s\n",
                       tr.ip, tr.warp, tr.colo, tr.loc);
            }
            return 0;
        }
        if (strcmp(argv[1], "--register") == 0) {
            warp_identity_t list[FASTWARP_MAX_IDENTITIES];
            int count = warp_load_identities(list, FASTWARP_MAX_IDENTITIES);
            warp_identity_t fresh;
            char err[256] = {0};
            if (warp_register_new_identity(&fresh, err, sizeof(err)) < 0) {
                fprintf(stderr, "Error: %s\n", err);
                return 1;
            }
            if (count < FASTWARP_MAX_IDENTITIES) list[count++] = fresh;
            else list[1 + warp_rand_u32(FASTWARP_MAX_IDENTITIES - 1)] = fresh;
            warp_save_identities(list, count);
            printf("Nueva identidad WARP registrada (%d en pool).\n", count);
            return 0;
        }
        if (strcmp(argv[1], "--import") == 0 && argc >= 3) {
            wg_profile_t imported;
            char err[256] = {0};
            if (wg_store_import_file(argv[2], &imported, err, sizeof(err)) < 0) {
                fprintf(stderr, "Error importando: %s\n", err);
                return 1;
            }
            printf("Perfil '%s' importado (%s:%u).\n",
                   imported.name, imported.endpoint_host, (unsigned)imported.endpoint_port);
            return 0;
        }
        if (strcmp(argv[1], "--connect") == 0) return ctrl_cli_connect_warp(0);
        if (strcmp(argv[1], "--rotate") == 0)  return ctrl_cli_connect_warp(1);
        if (strcmp(argv[1], "--connect-profile") == 0 && argc >= 3) return ctrl_cli_connect_profile(argv[2]);
        if (strcmp(argv[1], "--disconnect") == 0) {
            if (geteuid() != 0) { fprintf(stderr, "Ejecuta con sudo.\n"); return 1; }
            char err[256] = {0};
            if (wg_vpn_disconnect(err, sizeof(err)) < 0) { fprintf(stderr, "Error: %s\n", err); return 1; }
            printf("VPN desconectada; rutas, DNS y Kill-Switch restaurados.\n");
            return 0;
        }
        print_usage(argv[0]);
        return 1;
    }

    return run_gui(argc, argv, self_exe);
}
