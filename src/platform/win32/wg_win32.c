#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>

#include "../../infrastructure/wg_netlink.h"
#include "wfp_killswitch.h"
#include "wireguard.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* WireGuard NT dynamic DLL bindings (loaded from same directory as wirepulse.exe) */
static HMODULE g_wg_dll = NULL;
static WIREGUARD_CREATE_ADAPTER_FUNC    *fn_CreateAdapter = NULL;
static WIREGUARD_CLOSE_ADAPTER_FUNC     *fn_CloseAdapter = NULL;
static WIREGUARD_DELETE_DRIVER_FUNC     *fn_DeleteDriver = NULL;
static WIREGUARD_GET_ADAPTER_LUID_FUNC  *fn_GetAdapterLUID = NULL;
static WIREGUARD_SET_ADAPTER_STATE_FUNC *fn_SetAdapterState = NULL;
static WIREGUARD_SET_CONFIGURATION_FUNC *fn_SetConfiguration = NULL;
static WIREGUARD_GET_CONFIGURATION_FUNC *fn_GetConfiguration = NULL;

static WIREGUARD_ADAPTER_HANDLE g_adapter = NULL;
static NET_LUID                 g_adapter_luid;
static MIB_IPFORWARD_ROW2       g_default_route;
static int                      g_has_default_route = 0;
static MIB_IPFORWARD_ROW2       g_bypass_route;
static int                      g_has_bypass_route = 0;
static NET_LUID                 g_phys_luid;
static SOCKADDR_INET            g_phys_nexthop;
static int                      g_has_phys = 0;
static uint32_t                 g_cur_ep_ip_host = 0;
static uint16_t                 g_cur_ep_port = 0;

static int load_wireguard_dll(char *errbuf, size_t errlen) {
    if (g_wg_dll) return 0;

    wchar_t exe_path[MAX_PATH] = {0};
    DWORD n = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        snprintf(errbuf, errlen, "No se pudo determinar la ruta de wirepulse.exe");
        return -1;
    }
    wchar_t *slash = wcsrchr(exe_path, L'\\');
    if (slash) *(slash + 1) = L'\0';

    wchar_t dll_path[MAX_PATH + 32];
    swprintf(dll_path, MAX_PATH + 32, L"%swireguard.dll", exe_path);

    g_wg_dll = LoadLibraryExW(dll_path, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!g_wg_dll) {
        snprintf(errbuf, errlen,
                 "Falta wireguard.dll junto a wirepulse.exe (error %lu). Extrae el ZIP completo.",
                 (unsigned long)GetLastError());
        return -1;
    }

    fn_CreateAdapter    = (WIREGUARD_CREATE_ADAPTER_FUNC *)(void *)GetProcAddress(g_wg_dll, "WireGuardCreateAdapter");
    fn_CloseAdapter     = (WIREGUARD_CLOSE_ADAPTER_FUNC *)(void *)GetProcAddress(g_wg_dll, "WireGuardCloseAdapter");
    fn_DeleteDriver     = (WIREGUARD_DELETE_DRIVER_FUNC *)(void *)GetProcAddress(g_wg_dll, "WireGuardDeleteDriver");
    fn_GetAdapterLUID   = (WIREGUARD_GET_ADAPTER_LUID_FUNC *)(void *)GetProcAddress(g_wg_dll, "WireGuardGetAdapterLUID");
    fn_SetAdapterState  = (WIREGUARD_SET_ADAPTER_STATE_FUNC *)(void *)GetProcAddress(g_wg_dll, "WireGuardSetAdapterState");
    fn_SetConfiguration = (WIREGUARD_SET_CONFIGURATION_FUNC *)(void *)GetProcAddress(g_wg_dll, "WireGuardSetConfiguration");
    fn_GetConfiguration = (WIREGUARD_GET_CONFIGURATION_FUNC *)(void *)GetProcAddress(g_wg_dll, "WireGuardGetConfiguration");

    if (!fn_CreateAdapter || !fn_CloseAdapter || !fn_GetAdapterLUID ||
        !fn_SetAdapterState || !fn_SetConfiguration || !fn_GetConfiguration) {
        FreeLibrary(g_wg_dll);
        g_wg_dll = NULL;
        snprintf(errbuf, errlen, "wireguard.dll corrupta o versión incompatible");
        return -1;
    }
    return 0;
}

/* Dynamically resolved SetInterfaceDnsSettings (Windows 10 2004+ / Windows 11) */
typedef struct {
    ULONG   Version;
    ULONG64 Flags;
    PWSTR   Domain;
    PWSTR   NameServer;
    PWSTR   SearchList;
    ULONG   RegistrationEnabled;
    ULONG   RegisterAdapterName;
    ULONG   EnableLLMNR;
    ULONG   QueryAdapterName;
    PWSTR   ProfileNameServer;
} WP_DNS_INTERFACE_SETTINGS;

typedef DWORD (WINAPI *PFN_SetInterfaceDnsSettings)(GUID Interface, const WP_DNS_INTERFACE_SETTINGS *Settings);

static void apply_dns_windows(NET_LUID luid, const char *dns1, const char *dns2) {
    GUID guid;
    if (ConvertInterfaceLuidToGuid(&luid, &guid) != NO_ERROR) return;

    const char *d1 = (dns1 && dns1[0]) ? dns1 : "1.1.1.1";
    wchar_t wd1[64] = {0}, wd2[64] = {0}, ns[140] = {0};
    MultiByteToWideChar(CP_UTF8, 0, d1, -1, wd1, 64);
    if (dns2 && dns2[0]) {
        MultiByteToWideChar(CP_UTF8, 0, dns2, -1, wd2, 64);
        swprintf(ns, 140, L"%ls,%ls", wd1, wd2);
    } else {
        swprintf(ns, 140, L"%ls", wd1);
    }

    HMODULE hIphlp = GetModuleHandleW(L"iphlpapi.dll");
    if (hIphlp) {
        PFN_SetInterfaceDnsSettings pSetDns =
            (PFN_SetInterfaceDnsSettings)(void *)GetProcAddress(hIphlp, "SetInterfaceDnsSettings");
        if (pSetDns) {
            WP_DNS_INTERFACE_SETTINGS settings;
            memset(&settings, 0, sizeof(settings));
            settings.Version = 1; /* DNS_INTERFACE_SETTINGS_VERSION1 */
            settings.Flags = 0x2; /* DNS_SETTING_NAMESERVER */
            settings.NameServer = ns;
            if (pSetDns(guid, &settings) == NO_ERROR) return;
        }
    }

    /* Fallback for older Windows 10 builds: invoke netsh.exe directly (no cmd.exe) */
    wchar_t cmd[256];
    swprintf(cmd, 256, L"netsh.exe interface ipv4 set dnsservers name=\"WirePulse\" static %ls primary validate=no", wd1);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 4000);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

static int apply_wireguard_config(const wg_tunnel_spec_t *spec, char *errbuf, size_t errlen) {
    struct {
        WIREGUARD_INTERFACE iface;
        WIREGUARD_PEER      peer;
        WIREGUARD_ALLOWED_IP aip;
    } cfg;
    memset(&cfg, 0, sizeof(cfg));

    cfg.iface.Flags = WIREGUARD_INTERFACE_HAS_PRIVATE_KEY | WIREGUARD_INTERFACE_REPLACE_PEERS;
    memcpy(cfg.iface.PrivateKey, spec->privkey, WIREGUARD_KEY_LENGTH);
    cfg.iface.PeersCount = 1;

    cfg.peer.Flags = WIREGUARD_PEER_HAS_PUBLIC_KEY |
                     WIREGUARD_PEER_HAS_ENDPOINT |
                     WIREGUARD_PEER_HAS_PERSISTENT_KEEPALIVE |
                     WIREGUARD_PEER_REPLACE_ALLOWED_IPS;
    memcpy(cfg.peer.PublicKey, spec->peer_pubkey, WIREGUARD_KEY_LENGTH);
    if (spec->has_psk) {
        cfg.peer.Flags |= WIREGUARD_PEER_HAS_PRESHARED_KEY;
        memcpy(cfg.peer.PresharedKey, spec->preshared_key, WIREGUARD_KEY_LENGTH);
    }
    cfg.peer.PersistentKeepalive = spec->keepalive > 0 ? spec->keepalive : 25;
    cfg.peer.Endpoint.si_family = AF_INET;
    cfg.peer.Endpoint.Ipv4.sin_family = AF_INET;
    cfg.peer.Endpoint.Ipv4.sin_port = htons(spec->endpoint_port);
    if (inet_pton(AF_INET, spec->endpoint_ip, &cfg.peer.Endpoint.Ipv4.sin_addr) != 1) {
        SecureZeroMemory(&cfg, sizeof(cfg));
        snprintf(errbuf, errlen, "Endpoint IPv4 inválido");
        return -1;
    }
    cfg.peer.AllowedIPsCount = 1;

    cfg.aip.AddressFamily = AF_INET;
    cfg.aip.Address.V4.s_addr = 0;
    cfg.aip.Cidr = 0;

    BOOL ok = fn_SetConfiguration(g_adapter, &cfg.iface, (DWORD)sizeof(cfg));
    SecureZeroMemory(&cfg, sizeof(cfg));
    if (!ok) {
        snprintf(errbuf, errlen, "WireGuardSetConfiguration falló (error %lu)", (unsigned long)GetLastError());
        return -1;
    }
    return 0;
}

static int add_bypass_route_for_endpoint(const char *endpoint_ip, MIB_IPFORWARD_ROW2 *out_row) {
    if (!g_has_phys) return -1;
    MIB_IPFORWARD_ROW2 row;
    InitializeIpForwardEntry(&row);
    row.InterfaceLuid = g_phys_luid;
    row.DestinationPrefix.Prefix.si_family = AF_INET;
    row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    if (inet_pton(AF_INET, endpoint_ip, &row.DestinationPrefix.Prefix.Ipv4.sin_addr) != 1) return -1;
    row.DestinationPrefix.PrefixLength = 32;
    row.NextHop = g_phys_nexthop;
    row.Metric = 1;
    DWORD st = CreateIpForwardEntry2(&row);
    if (st != NO_ERROR && st != ERROR_OBJECT_ALREADY_EXISTS) return -1;
    *out_row = row;
    return 0;
}

static int set_adapter_ip_and_mtu(NET_LUID luid, const char *local_ipv4, uint32_t mtu, char *errbuf, size_t errlen) {
    /* Flush any prior IPv4 addresses on this adapter */
    PMIB_UNICASTIPADDRESS_TABLE tbl = NULL;
    if (GetUnicastIpAddressTable(AF_INET, &tbl) == NO_ERROR && tbl) {
        for (ULONG i = 0; i < tbl->NumEntries; i++) {
            if (tbl->Table[i].InterfaceLuid.Value == luid.Value) {
                DeleteUnicastIpAddressEntry(&tbl->Table[i]);
            }
        }
        FreeMibTable(tbl);
    }

    MIB_UNICASTIPADDRESS_ROW ip_row;
    InitializeUnicastIpAddressEntry(&ip_row);
    ip_row.InterfaceLuid = luid;
    ip_row.Address.si_family = AF_INET;
    ip_row.Address.Ipv4.sin_family = AF_INET;
    if (inet_pton(AF_INET, local_ipv4, &ip_row.Address.Ipv4.sin_addr) != 1) {
        snprintf(errbuf, errlen, "IP local inválida");
        return -1;
    }
    ip_row.OnLinkPrefixLength = 32;
    ip_row.DadState = IpDadStatePreferred;
    DWORD st = CreateUnicastIpAddressEntry(&ip_row);
    if (st != NO_ERROR && st != ERROR_OBJECT_ALREADY_EXISTS) {
        snprintf(errbuf, errlen, "CreateUnicastIpAddressEntry falló (%lu)", (unsigned long)st);
        return -1;
    }

    MIB_IPINTERFACE_ROW if_row;
    InitializeIpInterfaceEntry(&if_row);
    if_row.Family = AF_INET;
    if_row.InterfaceLuid = luid;
    if (GetIpInterfaceEntry(&if_row) == NO_ERROR) {
        if_row.UseAutomaticMetric = FALSE;
        if_row.Metric = 5;
        if_row.NlMtu = (mtu >= FASTWARP_MIN_MTU && mtu <= FASTWARP_MAX_MTU) ? mtu : FASTWARP_DEFAULT_MTU;
        if_row.SitePrefixLength = 0;
        SetIpInterfaceEntry(&if_row);
    }
    return 0;
}

int wg_vpn_connect(const wg_tunnel_spec_t *spec, char *errbuf, size_t errlen) {
    wg_vpn_disconnect(NULL, 0);

    if (load_wireguard_dll(errbuf, errlen) < 0) return -1;

    /* Discover current physical gateway for endpoint bypass BEFORE raising tunnel */
    SOCKADDR_INET dst_ep;
    memset(&dst_ep, 0, sizeof(dst_ep));
    dst_ep.si_family = AF_INET;
    dst_ep.Ipv4.sin_family = AF_INET;
    if (inet_pton(AF_INET, spec->endpoint_ip, &dst_ep.Ipv4.sin_addr) != 1) {
        snprintf(errbuf, errlen, "Endpoint IPv4 inválido");
        return -1;
    }

    MIB_IPFORWARD_ROW2 best;
    SOCKADDR_INET best_src;
    memset(&best, 0, sizeof(best));
    memset(&best_src, 0, sizeof(best_src));
    if (GetBestRoute2(NULL, 0, NULL, &dst_ep, 0, &best, &best_src) == NO_ERROR) {
        g_phys_luid = best.InterfaceLuid;
        g_phys_nexthop = best.NextHop;
        g_has_phys = 1;
    } else {
        g_has_phys = 0;
    }

    g_adapter = fn_CreateAdapter(L"WirePulse", L"WireGuard", NULL);
    if (!g_adapter) {
        snprintf(errbuf, errlen,
                 "No se pudo crear adaptador WireGuard NT (error %lu). Ejecuta como Administrador.",
                 (unsigned long)GetLastError());
        return -1;
    }
    fn_GetAdapterLUID(g_adapter, &g_adapter_luid);

    if (apply_wireguard_config(spec, errbuf, errlen) < 0) {
        wg_vpn_disconnect(NULL, 0);
        return -1;
    }

    if (!fn_SetAdapterState(g_adapter, WIREGUARD_ADAPTER_STATE_UP)) {
        snprintf(errbuf, errlen, "WireGuardSetAdapterState(UP) falló (%lu)", (unsigned long)GetLastError());
        wg_vpn_disconnect(NULL, 0);
        return -1;
    }

    if (set_adapter_ip_and_mtu(g_adapter_luid, spec->local_ipv4, spec->mtu, errbuf, errlen) < 0) {
        wg_vpn_disconnect(NULL, 0);
        return -1;
    }

    /* Install /32 host bypass route for the WireGuard server */
    if (add_bypass_route_for_endpoint(spec->endpoint_ip, &g_bypass_route) == 0) {
        g_has_bypass_route = 1;
    }

    /* Install 0.0.0.0/0 default route through WirePulse adapter (metric 5) */
    InitializeIpForwardEntry(&g_default_route);
    g_default_route.InterfaceLuid = g_adapter_luid;
    g_default_route.DestinationPrefix.Prefix.si_family = AF_INET;
    g_default_route.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
    g_default_route.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr = 0;
    g_default_route.DestinationPrefix.PrefixLength = 0;
    g_default_route.NextHop.si_family = AF_INET;
    g_default_route.NextHop.Ipv4.sin_family = AF_INET;
    g_default_route.NextHop.Ipv4.sin_addr.s_addr = 0;
    g_default_route.Metric = 5;
    DWORD rt_st = CreateIpForwardEntry2(&g_default_route);
    if (rt_st != NO_ERROR && rt_st != ERROR_OBJECT_ALREADY_EXISTS) {
        snprintf(errbuf, errlen, "No se pudo añadir ruta 0.0.0.0/0 (%lu)", (unsigned long)rt_st);
        wg_vpn_disconnect(NULL, 0);
        return -1;
    }
    g_has_default_route = 1;

    apply_dns_windows(g_adapter_luid, spec->dns1, spec->dns2);

    g_cur_ep_ip_host = ntohl(dst_ep.Ipv4.sin_addr.s_addr);
    g_cur_ep_port = spec->endpoint_port;

    if (spec->killswitch) {
        if (wfp_killswitch_enable(g_adapter_luid, g_cur_ep_ip_host, g_cur_ep_port, errbuf, errlen) < 0) {
            wg_vpn_disconnect(NULL, 0);
            return -1;
        }
    }
    return 0;
}

int wg_vpn_rotate(const wg_tunnel_spec_t *spec, char *errbuf, size_t errlen) {
    if (!g_adapter) {
        return wg_vpn_connect(spec, errbuf, errlen);
    }

    struct in_addr ep_addr;
    if (inet_pton(AF_INET, spec->endpoint_ip, &ep_addr) != 1) {
        snprintf(errbuf, errlen, "Endpoint IPv4 inválido");
        return -1;
    }
    uint32_t new_ep_host = ntohl(ep_addr.s_addr);

    /* 1. Add bypass route for new endpoint BEFORE switching WireGuard peer */
    MIB_IPFORWARD_ROW2 new_bypass;
    int added_new = (add_bypass_route_for_endpoint(spec->endpoint_ip, &new_bypass) == 0);

    /* 2. Atomically update WFP kill-switch endpoint filter if active */
    if (spec->killswitch) {
        if (wfp_killswitch_is_active()) {
            if (wfp_killswitch_update_endpoint(new_ep_host, spec->endpoint_port, errbuf, errlen) < 0) {
                return -1;
            }
        } else {
            if (wfp_killswitch_enable(g_adapter_luid, new_ep_host, spec->endpoint_port, errbuf, errlen) < 0) {
                return -1;
            }
        }
    } else {
        wfp_killswitch_disable();
    }

    /* 3. Hot-swap key & endpoint inside WireGuard NT kernel driver */
    if (apply_wireguard_config(spec, errbuf, errlen) < 0) {
        return -1;
    }

    /* 4. Remove old endpoint bypass route if different */
    if (added_new) {
        if (g_has_bypass_route &&
            g_bypass_route.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr !=
            new_bypass.DestinationPrefix.Prefix.Ipv4.sin_addr.s_addr) {
            DeleteIpForwardEntry2(&g_bypass_route);
        }
        g_bypass_route = new_bypass;
        g_has_bypass_route = 1;
    }

    set_adapter_ip_and_mtu(g_adapter_luid, spec->local_ipv4, spec->mtu, errbuf, errlen);
    apply_dns_windows(g_adapter_luid, spec->dns1, spec->dns2);

    g_cur_ep_ip_host = new_ep_host;
    g_cur_ep_port = spec->endpoint_port;
    return 0;
}

int wg_vpn_set_killswitch(int enable, char *errbuf, size_t errlen) {
    if (!enable) {
        wfp_killswitch_disable();
        return 0;
    }
    if (!g_adapter) return 0;
    return wfp_killswitch_enable(g_adapter_luid, g_cur_ep_ip_host, g_cur_ep_port, errbuf, errlen);
}

int wg_vpn_disconnect(char *errbuf, size_t errlen) {
    (void)errbuf; (void)errlen;
    wfp_killswitch_disable();

    if (g_has_default_route) {
        DeleteIpForwardEntry2(&g_default_route);
        g_has_default_route = 0;
    }
    if (g_has_bypass_route) {
        DeleteIpForwardEntry2(&g_bypass_route);
        g_has_bypass_route = 0;
    }
    if (g_adapter && fn_CloseAdapter) {
        fn_CloseAdapter(g_adapter);
        g_adapter = NULL;
    }
    if (fn_DeleteDriver) {
        fn_DeleteDriver();
    }
    g_has_phys = 0;
    g_cur_ep_ip_host = 0;
    g_cur_ep_port = 0;
    return 0;
}

int wg_vpn_get_stats(wg_stats_t *stats) {
    memset(stats, 0, sizeof(*stats));
    stats->killswitch_active = wfp_killswitch_is_active();
    if (!g_adapter || !fn_GetConfiguration) {
        stats->up = 0;
        return 0;
    }
    stats->up = 1;

    BYTE buf[4096];
    DWORD sz = (DWORD)sizeof(buf);
    if (!fn_GetConfiguration(g_adapter, (WIREGUARD_INTERFACE *)buf, &sz)) {
        return 0;
    }
    const WIREGUARD_INTERFACE *iface = (const WIREGUARD_INTERFACE *)buf;
    if (iface->PeersCount > 0 && sz >= sizeof(WIREGUARD_INTERFACE) + sizeof(WIREGUARD_PEER)) {
        const WIREGUARD_PEER *peer = (const WIREGUARD_PEER *)(buf + sizeof(WIREGUARD_INTERFACE));
        stats->rx_bytes = peer->RxBytes;
        stats->tx_bytes = peer->TxBytes;
        /* Convert Windows FILETIME (100ns since 1601-01-01) to Unix epoch seconds */
        if (peer->LastHandshake > 116444736000000000ULL) {
            stats->last_handshake_sec = (int64_t)((peer->LastHandshake - 116444736000000000ULL) / 10000000ULL);
        }
        if (peer->Endpoint.si_family == AF_INET) {
            inet_ntop(AF_INET, &peer->Endpoint.Ipv4.sin_addr, stats->endpoint_ip, sizeof(stats->endpoint_ip));
            stats->endpoint_port = ntohs(peer->Endpoint.Ipv4.sin_port);
        }
    }
    return 0;
}
